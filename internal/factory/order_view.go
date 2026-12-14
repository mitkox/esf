package factory

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/mitkox/esf/internal/evidence"
	"github.com/mitkox/esf/internal/spec"
)

type OrderView struct {
	ID         string    `json:"id"`
	Stage      string    `json:"stage"`
	Revision   uint64    `json:"revision"`
	Generation uint64    `json:"generation"`
	Updated    time.Time `json:"updated"`
	Subject    string    `json:"subject"`
	// Version and Head identify the V2 team projection. V1 rows leave both
	// fields empty, so existing clients keep the same shape.
	Version     string           `json:"version,omitempty"`
	Head        string           `json:"head,omitempty"`
	Previous    string           `json:"previous,omitempty"`
	Blockers    []string         `json:"blockers,omitempty"`
	Criteria    []map[string]any `json:"criteria,omitempty"`
	Tasks       []map[string]any `json:"tasks,omitempty"`
	Artifacts   []map[string]any `json:"artifacts,omitempty"`
	Questions   []map[string]any `json:"questions,omitempty"`
	Risks       []string         `json:"risks,omitempty"`
	Limits      string           `json:"limits,omitempty"`
	DecisionURL string           `json:"decision_url,omitempty"`
}

func (d *OrderDesk) ReadKey() ed25519.PublicKey { return ed25519.PublicKey(d.policy.ReadPublicKey) }
func (d *OrderDesk) Reader(user, role, project string) bool {
	person := d.policy.Approvals.People[user]
	return project == d.policy.Project && person.Teams != "" && person.GitHub != "" && slices.Contains(person.Roles, role)
}
func orderSubject(s WorkOrder) string {
	if s.Candidate.Digest != "" {
		return s.Candidate.Digest
	}
	if s.Scope.Digest != "" {
		return s.Scope.Digest
	}
	return digestOf([]any{s.ID, s.Revision, s.Inputs, s.Draft})
}
func summary(s WorkOrder) OrderView {
	return OrderView{ID: s.ID, Stage: s.Stage, Revision: s.Revision, Generation: s.Generation, Updated: s.Updated, Subject: orderSubject(s)}
}

// Index pages the sorted order directories before replaying their journals.
func (d *OrderDesk) Index(offset, limit int) ([]OrderView, int, error) {
	views := []OrderView{}
	entries, err := os.ReadDir(d.journal.root)
	if errors.Is(err, os.ErrNotExist) {
		return views, 0, nil
	}
	if err != nil {
		return nil, 0, err
	}
	entries = slices.DeleteFunc(entries, func(e os.DirEntry) bool { return !e.IsDir() })
	total := len(entries)
	offset = min(max(offset, 0), total)
	count := min(max(limit, 0), total-offset)
	for _, entry := range entries[offset : offset+count] {
		var s WorkOrder
		if _, err = d.journal.load(entry.Name(), &s); err != nil {
			return nil, 0, err
		}
		if s.ID != entry.Name() || s.Project != d.policy.Project {
			return nil, 0, errors.New("mismatched order project")
		}
		views = append(views, summary(s))
	}
	return views, total, nil
}
func (d *OrderDesk) Attachment(id, name, subject string) ([]byte, error) {
	var s WorkOrder
	if _, err := d.journal.load(id, &s); err != nil {
		return nil, err
	}
	if id != s.ID || s.Project != d.policy.Project || subject != orderSubject(s) {
		return nil, errors.New("changed review subject")
	}
	if name == "sources.json" {
		return json.Marshal(s.Inputs)
	}
	if name == "scope.json" && !s.Scope.IsZero() {
		return json.Marshal(s.Scope)
	}
	if name == "candidate.json" && !s.Candidate.IsZero() {
		return json.Marshal(s.Candidate)
	}
	if name == "receipt.json" && !s.Receipt.IsZero() {
		return json.Marshal(s.Receipt)
	}
	var c evidence.OrderCandidate
	if err := evidence.VerifyOrderSeal(s.Candidate, "candidate", d.verification(s).PublicKeys, &c); err != nil {
		return nil, err
	}
	return d.blob(s, c.Manifest[name])
}
func orderRows(seal evidence.OrderSeal) map[string]evidence.OrderResult {
	rows, _ := candidateRows(seal)
	return rows
}

func candidateRows(seal evidence.OrderSeal) (map[string]evidence.OrderResult, map[string]string) {
	var c evidence.OrderCandidate
	rows := map[string]evidence.OrderResult{}
	if json.Unmarshal(seal.Payload, &c) == nil {
		for _, r := range c.Results {
			rows[r.ID] = r
		}
	}
	return rows, c.Manifest
}

type measuredValue struct{ Actual, Unit, FixtureDigest, PackageDigest, ToolDigest, ProofDigest string }

func observed(r evidence.OrderResult) measuredValue {
	var v measuredValue
	if json.Unmarshal(r.Details, &v) != nil {
		return measuredValue{}
	}
	return v
}
func (d *OrderDesk) View(id string) (OrderView, error) {
	return d.ViewFor(id, "", "")
}
func (d *OrderDesk) ViewFor(id, user, role string) (OrderView, error) {
	var s WorkOrder
	if _, err := d.journal.load(id, &s); err != nil {
		return OrderView{}, err
	}
	if s.ID != id || s.Project != d.policy.Project {
		return OrderView{}, errors.New("mismatched order project")
	}
	v := summary(s)
	v.Blockers = slices.Clone(s.Draft.Blockers)
	if s.Hold != "" {
		v.Blockers = append(v.Blockers, s.Hold)
	}
	if err := d.validateInputs(s, time.Now()); err != nil {
		v.Blockers = append(v.Blockers, err.Error())
	}
	// Policy changes may block new actions, but they cannot change the
	// interpretation of the checks and choices in a sealed record.
	details := orderScopeDetails{Limits: d.policy.Limits, Checks: d.policy.Catalog.Checks, Options: d.policy.Options, MaxRisk: d.policy.MaxRisk}
	var scope evidence.OrderScope
	if !s.Scope.IsZero() {
		details = orderScopeDetails{}
		if err := evidence.VerifyOrderSeal(s.Scope, "scope", d.verification(s).PublicKeys, &scope); err != nil {
			return OrderView{}, err
		}
		if err := json.Unmarshal(scope.Details, &details); err != nil {
			return OrderView{}, err
		}
	}
	v.Risks = []string{string(details.MaxRisk)}
	v.Limits = fmt.Sprintf("%d of %d attempts, %d of %d repairs, reserved %d of %d micro-USD", s.Attempts, details.Limits.MaxAttempts, s.Repairs, details.Limits.Repairs, s.Spent, details.Limits.MaxCostMicros)
	for _, q := range s.Draft.Questions {
		v.Questions = append(v.Questions, map[string]any{"id": q.ID, "description": q.Description, "choices": q.Choices, "selected": s.Choices[q.ID], "sources": q.Sources})
	}
	for _, t := range s.Draft.Graph {
		v.Tasks = append(v.Tasks, map[string]any{"id": t.ID, "repository": t.Repository, "depends": t.Depends, "paths": t.Paths})
	}
	current, manifest := candidateRows(s.Candidate)
	var previous map[string]evidence.OrderResult
	if n := len(s.Prior); n > 0 {
		prior := s.Prior[n-1]
		v.Previous = prior.Digest
		previous = orderRows(prior)
	}
	add := func(id string, c spec.Criterion, f OrderFeedback) {
		var sources []map[string]string
		for _, ref := range c.Sources {
			team, key, _ := strings.Cut(ref, "/")
			for _, src := range s.Inputs[team].Statements {
				if src.ID == key {
					sources = append(sources, map[string]string{"team": team, "id": key, "text": src.Text})
				}
			}
		}
		r := current[id]
		if s.Stage == "Attested" && r.Status == "PENDING_HUMAN" {
			r.Status = "MANUAL_PASS"
		}
		if r.Status == "" {
			r.Status = "MISSING"
		}
		if slices.ContainsFunc(scope.Supersessions, func(x evidence.OrderSupersession) bool { return x.ID == id }) {
			r.Status = "SUPERSEDED"
		}
		check := details.Checks[c.Check]
		role, rubric := check.ManualRole, check.Rubric
		optionDigest := ""
		if f.ID != "" {
			c.Items = []string{f.Item}
			def, ok := s.ReturnedChecks[f.ID]
			if !ok {
				def, _ = feedbackCheck(details.Checks, f)
			}
			c.Check, c.Expected, c.Unit = def.ID, def.Definition.Expected, def.Definition.Unit
			role, rubric = f.ManualRole, f.Rubric
			if f.Option != "" && details.Options[f.Option] == def.ID {
				optionDigest = digestOf([]any{f.Option, def})
			}
		}
		actual, prior := observed(r), observed(previous[id])
		v.Criteria = append(v.Criteria, map[string]any{
			"id": id, "sources": sources, "items": c.Items, "requirement": c.Requirement, "given": c.Given, "when": c.When,
			"check": c.Check, "expected": c.Expected, "unit": c.Unit,
			"actual": actual.Actual, "actual_unit": actual.Unit, "status": r.Status,
			"previous": prior.Actual, "previous_unit": prior.Unit, "previous_status": previous[id].Status,
			"proof": r.Proof, "option": f.Option, "option_digest": optionDigest, "feedback": f.Text, "rubric": rubric, "manual_role": role,
		})
	}
	byID := map[string]spec.Criterion{}
	for _, c := range s.Draft.Criteria {
		add(c.ID, c, OrderFeedback{})
		byID[c.ID] = c
	}
	for _, f := range s.Feedback {
		add(f.ID, byID[f.Criterion], f)
	}
	verified := s.Stage != "ArtifactReady"
	addArtifact := func(name, digest string, size int) {
		v.Artifacts = append(v.Artifacts, map[string]any{"name": name, "digest": digest, "size": size})
	}
	addJSON := func(name string, value any) {
		b := orderJSON(value)
		addArtifact(name, digestOfBytes(b), len(b))
	}
	addJSON("sources.json", s.Inputs)
	if !s.Scope.IsZero() {
		addJSON("scope.json", s.Scope)
	}
	if !s.Candidate.IsZero() {
		addJSON("candidate.json", s.Candidate)
		b, err := d.bundle(s)
		if err != nil {
			v.Blockers = append(v.Blockers, "missing or altered evidence")
		} else {
			if s.Stage == "ArtifactReady" {
				verified = d.checkBundle(s, b) == nil
				if !verified {
					v.Blockers = append(v.Blockers, "candidate verification failed")
				}
			}
			// bundle already checked every blob against the signed manifest.
			for _, name := range slices.Sorted(maps.Keys(b.Attachments)) {
				addArtifact(name, manifest[name], len(b.Attachments[name]))
			}
		}
	}
	if !s.Receipt.IsZero() {
		addJSON("receipt.json", s.Receipt)
	}
	prefix := d.policy.Approvals.ReviewPath
	eligible := d.Reader(user, role, s.Project) && d.policy.Approvals.reviewers(s)[user] != ""
	if s.Stage == "Draft" {
		eligible = eligible && d.ownsQuestion(s, user, "")
	}
	if _, _, roles, err := d.decisionSubject(s); err == nil && eligible && roles[role] > 0 && strings.HasPrefix(prefix, "/") && !strings.HasPrefix(prefix, "//") && verified && d.reviewPolicy(s) == nil {
		v.DecisionURL = strings.TrimSuffix(prefix, "/") + "/" + url.PathEscape(id) + "?subject=" + url.QueryEscape(v.Subject)
	}
	return v, nil
}

// ── V2 team view (U14) ─────────────────────────────────────────────────────
//
// The projection is a read-only interpretation of the signed V2 journal. It
// grants no authority and never signs. Every section is bounded by the journal
// record limits; private expectations, fixtures, raw proof and tool digests
// stay outside the projection on purpose.

const (
	// V2ViewVersion marks a V2 projection row or detail.
	V2ViewVersion = "v2"
	// V2ViewSchema pins the projection document.
	V2ViewSchema = "esf/order/view/v2"
	// V2ReadAudience is the signature domain of a V2 read assertion. It is
	// deliberately distinct from every decision and journal domain.
	V2ReadAudience = "esf.order.read.v2"

	// The four read classes KTD5 distinguishes for the private team view.
	V2RoleReader      = "reader"
	V2RoleContributor = "contributor"
	V2RoleReviewer    = "reviewer"
	V2RoleTrial       = "trial"

	v2ViewHeadDomain   = "esf/order/view/head/v2\x00"
	v2ViewMaxArtifacts = 512
	v2ViewMaxHolds     = 64
)

var (
	// ErrV2ViewAccess denies a projection or artifact to a reader whose current
	// role does not cover the requested class.
	ErrV2ViewAccess = errors.New("V2 view access denied")
	// ErrV2ViewArtifact denies a name that is absent from the role-filtered
	// allowlist or whose immutable subject differs.
	ErrV2ViewArtifact = errors.New("V2 artifact is not part of the projection")

	v2RoleClasses  = []string{V2RoleReader, V2RoleContributor, V2RoleReviewer, V2RoleTrial}
	v2ViewNameExpr = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
)

// V2TeamView is the role-filtered team projection: goal and current decision
// first, then attribution, exclusions, tasks, deadlines, spend, holds, examples,
// judgments, corrections, candidates, trial material and the artifact allowlist.
type V2TeamView struct {
	Schema     string    `json:"schema"`
	ID         string    `json:"id"`
	Version    string    `json:"version"`
	Project    string    `json:"project"`
	Head       string    `json:"head"`
	Projection string    `json:"projection"`
	Person     string    `json:"person"`
	Role       string    `json:"role"`
	Stage      string    `json:"stage"`
	Revision   uint64    `json:"revision"`
	Generation uint64    `json:"generation"`
	Created    time.Time `json:"created"`
	Updated    time.Time `json:"updated"`
	Expires    time.Time `json:"expires,omitempty"`
	Closed     bool      `json:"closed"`

	State        V2StateView        `json:"state"`
	Goal         V2GoalView         `json:"goal"`
	Current      *V2DecisionView    `json:"current_decision,omitempty"`
	Sources      []V2SourceView     `json:"sources,omitempty"`
	Exclusions   []V2ExclusionView  `json:"exclusions,omitempty"`
	Tasks        []V2TaskView       `json:"tasks,omitempty"`
	Deadlines    []V2DeadlineView   `json:"deadlines,omitempty"`
	Spend        V2SpendView        `json:"spend"`
	Holds        []V2HoldView       `json:"holds,omitempty"`
	Examples     []V2ExampleView    `json:"examples,omitempty"`
	Judgments    []V2JudgmentView   `json:"judgments,omitempty"`
	Corrections  []V2CorrectionView `json:"corrections,omitempty"`
	Decisions    []V2DecisionView   `json:"decisions,omitempty"`
	Candidate    *V2CandidateView   `json:"candidate,omitempty"`
	Candidates   []V2CandidateView  `json:"candidates,omitempty"`
	Trial        *V2TrialView       `json:"trial,omitempty"`
	RevisionView V2RevisionView     `json:"revision_view"`
	Actions      []V2ActionView     `json:"actions,omitempty"`
	Artifacts    []V2ArtifactView   `json:"artifacts,omitempty"`
	Missing      []string           `json:"missing,omitempty"`

	// generated holds the exact bytes named by the allowlist for artifacts the
	// projection renders itself. Blob-backed artifacts are loaded on demand.
	generated map[string][]byte `json:"-"`
	manifest  map[string]string `json:"-"`
}

// V2StateView separates the states a reader must not confuse.
type V2StateView struct {
	Class  string `json:"class"`
	Reason string `json:"reason,omitempty"`
}

// V2GoalView is the recorded original request and its attribution.
type V2GoalView struct {
	Text    string    `json:"text,omitempty"`
	Author  string    `json:"author,omitempty"`
	Team    string    `json:"team,omitempty"`
	Role    string    `json:"role,omitempty"`
	Sponsor string    `json:"sponsor,omitempty"`
	At      time.Time `json:"at,omitempty"`
}

// V2SourceView attributes one recorded input and links it to its disposition.
type V2SourceView struct {
	ID          string    `json:"id"`
	Author      string    `json:"author"`
	Team        string    `json:"team,omitempty"`
	Kind        string    `json:"kind,omitempty"`
	Revision    uint64    `json:"revision"`
	At          time.Time `json:"at,omitempty"`
	Digest      string    `json:"digest,omitempty"`
	Parent      string    `json:"parent,omitempty"`
	Text        string    `json:"text"`
	Disposition string    `json:"disposition,omitempty"`
	Reason      string    `json:"reason,omitempty"`
	DuplicateOf string    `json:"duplicate_of,omitempty"`
	Examples    []string  `json:"examples,omitempty"`
}

// V2ExclusionView explains why one contribution or assumption is not planned.
type V2ExclusionView struct {
	Kind        string `json:"kind"`
	Source      string `json:"source,omitempty"`
	Reason      string `json:"reason"`
	DuplicateOf string `json:"duplicate_of,omitempty"`
}

// V2TaskView is one authorized work item with its scheduling prerequisites.
type V2TaskView struct {
	ID            string   `json:"id"`
	Kind          string   `json:"kind,omitempty"`
	Owner         string   `json:"owner,omitempty"`
	Repository    string   `json:"repository,omitempty"`
	Summary       string   `json:"summary,omitempty"`
	Risk          string   `json:"risk,omitempty"`
	Depends       []string `json:"depends,omitempty"`
	Prerequisites []string `json:"prerequisites,omitempty"`
	Reads         []string `json:"reads,omitempty"`
	Writes        []string `json:"writes,omitempty"`
	Artifacts     []string `json:"artifacts,omitempty"`
	Consumers     []string `json:"consumers,omitempty"`
	Examples      []string `json:"examples,omitempty"`
	State         string   `json:"state"`
	Reason        string   `json:"reason,omitempty"`
}

// V2OwnerView names one person or role that can clear a hold or decide.
type V2OwnerView struct {
	Person    string    `json:"person,omitempty"`
	Role      string    `json:"role,omitempty"`
	Alternate bool      `json:"alternate,omitempty"`
	Deadline  time.Time `json:"deadline,omitempty"`
}

// V2HoldView is one reason work cannot advance and who can clear it.
type V2HoldView struct {
	Kind     string        `json:"kind"`
	Subject  string        `json:"subject,omitempty"`
	Detail   string        `json:"detail"`
	Owners   []V2OwnerView `json:"owners,omitempty"`
	Deadline time.Time     `json:"deadline,omitempty"`
}

// V2DeadlineView is one time limit the team must know about.
type V2DeadlineView struct {
	Kind    string    `json:"kind"`
	Subject string    `json:"subject,omitempty"`
	Owner   string    `json:"owner,omitempty"`
	At      time.Time `json:"at"`
	Expired bool      `json:"expired,omitempty"`
}

// V2SpendView is the per-order spend and the remaining approval.
type V2SpendView struct {
	CeilingMicros   int64            `json:"ceiling_micros"`
	SettledMicros   int64            `json:"settled_micros"`
	OpenMicros      int64            `json:"open_micros"`
	RemainingMicros int64            `json:"remaining_micros"`
	EstimatedMicros int64            `json:"estimated_micros,omitempty"`
	Phases          map[string]int64 `json:"phases,omitempty"`
	Reservations    int              `json:"reservations,omitempty"`
	Expires         time.Time        `json:"expires,omitempty"`
	Unknown         bool             `json:"unknown,omitempty"`
}

// V2ExampleView pairs one promised behavior with its public expectation, the
// observed result when evidence exists, and the exact decision subject that
// governs a manual judgment.
type V2ExampleView struct {
	ID              string   `json:"id"`
	Sources         []string `json:"sources,omitempty"`
	Requirement     string   `json:"requirement"`
	Given           string   `json:"given,omitempty"`
	When            string   `json:"when,omitempty"`
	Then            string   `json:"then,omitempty"`
	Check           string   `json:"check,omitempty"`
	Expected        string   `json:"expected"`
	Unit            string   `json:"unit"`
	Status          string   `json:"status"`
	Observed        string   `json:"observed,omitempty"`
	ObservedUnit    string   `json:"observed_unit,omitempty"`
	Tasks           []string `json:"tasks,omitempty"`
	Proof           string   `json:"proof,omitempty"`
	Media           string   `json:"media,omitempty"`
	ProofRestricted bool     `json:"proof_restricted,omitempty"`
	DecisionSubject string   `json:"decision_subject,omitempty"`
	ManualRole      string   `json:"manual_role,omitempty"`
	Rubric          string   `json:"rubric,omitempty"`
	ProposedTest    string   `json:"proposed_test,omitempty"`
}

// V2JudgmentView is one pending or settled human criterion judgment.
type V2JudgmentView struct {
	Example    string    `json:"example"`
	Role       string    `json:"role"`
	Subject    string    `json:"subject"`
	Owner      string    `json:"owner,omitempty"`
	Alternates []string  `json:"alternates,omitempty"`
	Deadline   time.Time `json:"deadline,omitempty"`
	Status     string    `json:"status"`
	Rubric     string    `json:"rubric,omitempty"`
}

// V2CorrectionView retains one correction and whether it still applies.
type V2CorrectionView struct {
	ID           string    `json:"id"`
	Kind         string    `json:"kind"`
	Checkpoint   string    `json:"checkpoint,omitempty"`
	Subject      string    `json:"subject,omitempty"`
	Text         string    `json:"text,omitempty"`
	ScopeChange  bool      `json:"scope_change,omitempty"`
	Pending      bool      `json:"pending,omitempty"`
	At           time.Time `json:"at,omitempty"`
	Digest       string    `json:"digest,omitempty"`
	SupersededBy string    `json:"superseded_by,omitempty"`
}

// V2WinnerView is the recorded outcome a repeated decision resolves to.
type V2WinnerView struct {
	Verdict    string    `json:"verdict"`
	Resolution string    `json:"resolution"`
	EventID    string    `json:"event_id"`
	Complete   bool      `json:"complete"`
	At         time.Time `json:"at"`
}

// V2ActionView names an eligible gateway action without a bearer link. The
// operator gateway issues every challenge and confirmation.
type V2ActionView struct {
	Kind    string `json:"kind"`
	Role    string `json:"role,omitempty"`
	Subject string `json:"subject,omitempty"`
}

// V2DecisionView is one decision subject, its current owners and the winner
// when the subject is already settled.
type V2DecisionView struct {
	Subject     string         `json:"subject"`
	Purpose     string         `json:"purpose"`
	Status      string         `json:"status"`
	Verdict     string         `json:"verdict,omitempty"`
	Resolution  string         `json:"resolution,omitempty"`
	Required    int            `json:"required,omitempty"`
	Counted     int            `json:"counted,omitempty"`
	Roles       []string       `json:"roles,omitempty"`
	Owners      []V2OwnerView  `json:"owners,omitempty"`
	Deadline    time.Time      `json:"deadline,omitempty"`
	Handled     int            `json:"handled,omitempty"`
	Retired     int            `json:"retired,omitempty"`
	Winner      *V2WinnerView  `json:"winner,omitempty"`
	Corrections []string       `json:"corrections,omitempty"`
	Actions     []V2ActionView `json:"actions,omitempty"`
}

// V2CandidateView is one published candidate generation and its disposition.
type V2CandidateView struct {
	Digest            string            `json:"digest"`
	Generation        uint64            `json:"generation"`
	At                time.Time         `json:"at,omitempty"`
	Disposition       string            `json:"disposition,omitempty"`
	Current           bool              `json:"current,omitempty"`
	Sealed            bool              `json:"sealed,omitempty"`
	Package           string            `json:"package,omitempty"`
	TrialInstructions string            `json:"trial_instructions,omitempty"`
	Phases            map[string]string `json:"phases,omitempty"`
	Failed            bool              `json:"failed,omitempty"`
	Missing           []string          `json:"missing,omitempty"`
}

// V2TrialView exposes the trial instructions only when the exact candidate
// published them.
type V2TrialView struct {
	Instructions *V2ArtifactView `json:"instructions,omitempty"`
	Available    bool            `json:"available"`
	Reason       string          `json:"reason,omitempty"`
}

// V2RevisionView records the binding differences a reader can compare without
// inferring them from a stage name.
type V2RevisionView struct {
	ScopeDigest     string `json:"scope_digest,omitempty"`
	DraftDigest     string `json:"draft_digest,omitempty"`
	DiscoveryDigest string `json:"discovery_digest,omitempty"`
	EnvelopeDigest  string `json:"envelope_digest,omitempty"`
	CandidateDigest string `json:"candidate_digest,omitempty"`
	PreviousDigest  string `json:"previous_digest,omitempty"`
}

// V2ArtifactView is one name the projection allows this reader to download.
// Subject is the immutable decision subject for reviewer packets; the console
// requires the same subject on the signed assertion.
type V2ArtifactView struct {
	Name    string `json:"name"`
	Digest  string `json:"digest"`
	Size    int    `json:"size,omitempty"`
	Kind    string `json:"kind"`
	Subject string `json:"subject,omitempty"`
}

// ReadKey returns the configured V1/V2 read verification key. It is public
// material; the coordinator and decision signing keys never leave their owners.
func (d *V2Desk) ReadKey() ed25519.PublicKey {
	return ed25519.PublicKey(slices.Clone(d.policy.ReadPublicKey))
}

// OpenV2OrderReader opens the private read-only projection of a V2 journal.
// A protected installation still needs the coordinator key to write, but the
// console only verifies public signatures, so it must not require that
// credential.
func OpenV2OrderReader(cfg Config) (*V2Desk, error) {
	read := cfg
	if read.Orders.V2Mode == V2Protected {
		// validateV2Orders demands the signing key for protected writers. The
		// journal path, policy and public key are identical for a reader.
		read.Orders.V2Mode = V2Shadow
	}
	return OpenV2OrderDesk(read, false)
}

// v2ViewHead derives the opaque head token from the signed journal entry
// digest. It reveals neither the sequence nor the digest, and the console
// recomputes it before every projection read.
func v2ViewHead(digest string) string {
	sum := sha256.Sum256([]byte(v2ViewHeadDomain + digest))
	return "h2-" + base64.RawURLEncoding.EncodeToString(sum[:24])
}

// V2ViewHead exposes the token derivation for callers that already hold a
// signed journal entry digest (health checks and pairing tests).
func V2ViewHead(digest string) string { return v2ViewHead(digest) }

// Index pages V2 order directories and returns the opaque signed head for each
// row. A V1 order reader cannot use these rows because the version differs.
func (d *V2Desk) Index(offset, limit int) ([]OrderView, int, error) {
	views := []OrderView{}
	entries, err := os.ReadDir(d.journal.root)
	if errors.Is(err, os.ErrNotExist) {
		return views, 0, nil
	}
	if err != nil {
		return nil, 0, err
	}
	entries = slices.DeleteFunc(entries, func(e os.DirEntry) bool { return !e.IsDir() })
	total := len(entries)
	offset = min(max(offset, 0), total)
	count := min(max(limit, 0), total-offset)
	for _, entry := range entries[offset : offset+count] {
		var order V2Order
		seq, err := d.journal.load(entry.Name(), &order)
		if err != nil {
			return nil, 0, err
		}
		if seq == 0 || order.valid() != nil || order.ID != entry.Name() || order.Project != d.policy.Project {
			return nil, 0, errors.New("mismatched V2 order project")
		}
		_, digest, err := d.journal.head(entry.Name())
		if err != nil {
			return nil, 0, err
		}
		views = append(views, OrderView{
			ID: order.ID, Version: V2ViewVersion, Stage: order.Stage, Revision: order.Revision,
			Generation: order.Generation, Updated: order.Updated, Head: v2ViewHead(digest),
		})
	}
	return views, total, nil
}

// v2ViewLoad reads the current order and the anchor-verified head digest in one
// pass. A pending transition or mismatched anchor fails closed.
func (d *V2Desk) v2ViewLoad(id string) (V2Order, string, error) {
	unlock, err := d.journal.lock(id, false)
	if err != nil {
		return V2Order{}, "", err
	}
	defer unlock()
	entry, digest, err := d.journal.read(id, map[string]bool{})
	if err != nil {
		return V2Order{}, "", err
	}
	if entry.Sequence == 0 {
		return V2Order{}, "", os.ErrNotExist
	}
	var order V2Order
	if err = json.Unmarshal(entry.Snapshot, &order); err != nil {
		return V2Order{}, "", err
	}
	if err = order.valid(); err != nil || order.ID != id || order.Project != d.policy.Project {
		return V2Order{}, "", errors.New("mismatched V2 order project")
	}
	return order, digest, nil
}

// v2ViewAccess resolves the operator-declared read class against the current
// person registry and the order's own assignments. Role revocation takes effect
// on the next read because the policy is reloaded for every request.
func (d *V2Desk) v2ViewAccess(order V2Order, proposal V2ProposalState, decisions V2DecisionState, user, role string) (string, error) {
	person, ok := d.policy.Approvals.People[user]
	if !ok || person.Teams == "" || person.GitHub == "" || order.Project != d.policy.Project {
		return "", ErrV2ViewAccess
	}
	class := d.v2RoleClass(order, proposal, decisions, user)
	if role == "" {
		role = V2RoleReader
	}
	if !slices.Contains(v2RoleClasses, role) {
		return "", ErrV2ViewAccess
	}
	// A higher class never trusts the caller's word; a lower one may be chosen
	// deliberately because it grants strictly less.
	if role != class && role != V2RoleReader {
		return "", ErrV2ViewAccess
	}
	return role, nil
}

// v2RoleClass derives the strongest current read class from the live policy and
// the recorded assignments. A contributor is an author; a reviewer is an
// operator-enrolled reviewer, an assignment owner or alternate, or a counted
// voter; a trial user is an operator-enrolled trial role.
func (d *V2Desk) v2RoleClass(order V2Order, proposal V2ProposalState, decisions V2DecisionState, user string) string {
	person := d.policy.Approvals.People[user]
	if slices.Contains(person.Roles, V2RoleTrial) || v2RoleHolder(proposal.Envelope, user, V2RoleTrial) {
		return V2RoleTrial
	}
	if slices.Contains(person.Roles, V2RoleReviewer) {
		return V2RoleReviewer
	}
	for _, assignment := range decisions.Assignments {
		if assignment.Owner == user || slices.Contains(assignment.Alternates, user) {
			return V2RoleReviewer
		}
	}
	for _, votes := range decisions.Votes {
		for _, vote := range votes {
			if vote.Principal == user {
				return V2RoleReviewer
			}
		}
	}
	if request, ok, err := order.Request(); err == nil && ok && request.Author == user {
		return V2RoleContributor
	}
	for _, contribution := range order.Inputs {
		if contribution.Author == user {
			return V2RoleContributor
		}
	}
	return V2RoleReader
}

// v2ViewFacts is the bounded input to the projection. Keeping it separate from
// the wire types lets the state classifier be tested with explicit evidence.
type v2ViewFacts struct {
	Order        V2Order
	Proposal     V2ProposalState
	HasProposal  bool
	Decisions    V2DecisionState
	Current      V2CandidateRef
	HasCandidate bool
	Document     *evidence.OrderV2Candidate
	CandidateErr string
	Now          time.Time
	User         string
	Role         string
	ReviewerRole bool
}

func (f v2ViewFacts) frozen() spec.V2Frozen { return f.Proposal.Frozen }
func (f v2ViewFacts) hasFrozen() bool       { return f.Proposal.Frozen.Digest != "" }
func (f v2ViewFacts) draft() spec.V2Draft   { return f.Proposal.Draft }
func (f v2ViewFacts) examples() []spec.V2Example {
	if f.hasFrozen() {
		return f.frozen().Examples
	}
	return f.draft().Examples
}
func (f v2ViewFacts) tasks() []spec.V2Task {
	if f.hasFrozen() {
		return f.frozen().Tasks
	}
	return f.draft().Tasks
}
func (f v2ViewFacts) checkpoints() []spec.V2Checkpoint {
	if f.hasFrozen() {
		return f.frozen().Checkpoints
	}
	return f.draft().Checkpoints
}
func (f v2ViewFacts) results() map[string]evidence.OrderV2Result {
	out := map[string]evidence.OrderV2Result{}
	if f.Document == nil {
		return out
	}
	for _, result := range f.Document.Results {
		out[result.ID] = result
	}
	return out
}
func (f v2ViewFacts) manualAssignment(example string) V2Assignment {
	var found V2Assignment
	for _, id := range slices.Sorted(maps.Keys(f.Decisions.Assignments)) {
		assignment := f.Decisions.Assignments[id]
		if slices.Contains(assignment.Manual, example) && (found.ID == "" || assignment.ID < found.ID) {
			found = assignment
		}
	}
	return found
}
func (f v2ViewFacts) assignment(id string) (V2Assignment, bool) {
	assignment, ok := f.Decisions.Assignments[id]
	return assignment, ok
}

// V2ViewFor builds the current role-filtered projection and its projection
// digest. It refuses a reader whose live role no longer covers the requested
// class, and it never trusts a stored signature it cannot verify.
func (d *V2Desk) V2ViewFor(id, user, role string) (V2TeamView, error) {
	order, headDigest, err := d.v2ViewLoad(id)
	if err != nil {
		return V2TeamView{}, err
	}
	var proposal V2ProposalState
	hasProposal := false
	if err = order.Unit(v2ProposalUnit, &proposal); err == nil {
		hasProposal = true
		if proposal.Frozen.Digest != "" && !proposal.Frozen.Sealed() {
			return V2TeamView{}, errors.New("altered V2 frozen proposal")
		}
		if proposal.Draft.Digest != "" && !proposal.Draft.Sealed() {
			return V2TeamView{}, errors.New("altered V2 draft proposal")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return V2TeamView{}, err
	}
	var decisions V2DecisionState
	if err = order.Unit(v2DecisionUnit, &decisions); err != nil && !errors.Is(err, os.ErrNotExist) {
		return V2TeamView{}, err
	}
	if decisions.Schema != "" {
		if err = decisions.valid(); err != nil {
			return V2TeamView{}, err
		}
	}
	decisions.init()
	granted, err := d.v2ViewAccess(order, proposal, decisions, user, role)
	if err != nil {
		return V2TeamView{}, err
	}
	current, hasCandidate, err := order.CurrentCandidate()
	if err != nil {
		return V2TeamView{}, err
	}
	history, err := order.CandidateHistory()
	if err != nil {
		return V2TeamView{}, err
	}
	var document *evidence.OrderV2Candidate
	candidateErr := ""
	if hasCandidate {
		document, err = d.v2CandidateDocument(order, current)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				candidateErr = "candidate evidence failed its integrity check"
			}
			document = nil
		}
	}
	facts := v2ViewFacts{
		Order: order, Proposal: proposal, HasProposal: hasProposal, Decisions: decisions,
		Current: current, HasCandidate: hasCandidate, Document: document,
		CandidateErr: candidateErr, Now: d.Now(), User: user, Role: granted,
		ReviewerRole: slices.Contains(d.policy.Approvals.People[user].Roles, V2RoleReviewer),
	}
	view := V2TeamView{
		Schema: V2ViewSchema, ID: order.ID, Version: V2ViewVersion, Project: order.Project,
		Head: v2ViewHead(headDigest), Person: user, Role: granted, Stage: order.Stage,
		Revision: order.Revision, Generation: order.Generation, Created: order.Created,
		Updated: order.Updated, Expires: order.Expires, Closed: v2ClosedStage(order.Stage),
	}
	if request, ok, requestErr := order.Request(); requestErr == nil && ok {
		view.Goal = V2GoalView{
			Text: request.Text, Author: request.Author, Team: request.Team,
			Role: request.Role, Sponsor: request.Sponsor, At: request.At,
		}
	} else if requestErr != nil {
		return V2TeamView{}, requestErr
	}
	view.RevisionView = V2RevisionView{
		ScopeDigest: proposal.Frozen.Digest, DraftDigest: proposal.Draft.Digest,
		DiscoveryDigest: proposal.DiscoveryDigest, EnvelopeDigest: proposal.Envelope.Digest,
	}
	if candidate, ok := currentCandidate(history, hasCandidate, current); ok {
		view.RevisionView.CandidateDigest = candidate.Digest
	}
	if len(history) > 1 {
		view.RevisionView.PreviousDigest = history[len(history)-2].Digest
	}
	view.Sources, view.Exclusions = v2ViewSources(facts)
	view.Tasks = v2ViewTasks(facts)
	view.Examples = v2ViewExamples(facts)
	view.Judgments = v2ViewJudgments(facts)
	view.Decisions, view.Current = v2ViewDecisions(facts)
	view.Spend = v2ViewSpend(facts)
	view.Deadlines = v2ViewDeadlines(facts)
	view.Corrections = v2ViewCorrections(facts)
	view.Candidates, view.Candidate = v2ViewCandidates(facts, history)
	view.Actions = v2ViewActions(facts)
	generated, allow, manifest := d.v2ViewArtifacts(facts, view)
	view.generated, view.manifest = generated, manifest
	view.Trial = v2ViewTrial(facts, allow)
	view.State, view.Holds = v2ViewState(facts, view)
	for _, entry := range allow {
		view.Artifacts = append(view.Artifacts, entry)
	}
	slices.SortFunc(view.Artifacts, func(a, b V2ArtifactView) int { return strings.Compare(a.Name, b.Name) })
	if len(view.Artifacts) > v2ViewMaxArtifacts {
		view.Artifacts = view.Artifacts[:v2ViewMaxArtifacts]
	}
	view.Missing = v2ViewMissing(facts, view)
	view.sealProjection()
	return view, nil
}

func currentCandidate(history []V2CandidateRef, has bool, current V2CandidateRef) (V2CandidateRef, bool) {
	if has {
		return current, true
	}
	if len(history) > 0 {
		return history[len(history)-1], true
	}
	return V2CandidateRef{}, false
}

// sealProjection binds head, person, role and the exact visible artifacts. A
// changed comment changes the head, so the digest changes with it.
func (v *V2TeamView) sealProjection() {
	type artifactRef struct {
		Name    string
		Digest  string
		Subject string
	}
	refs := make([]artifactRef, 0, len(v.Artifacts))
	for _, artifact := range v.Artifacts {
		refs = append(refs, artifactRef{artifact.Name, artifact.Digest, artifact.Subject})
	}
	v.Projection = digestOf(struct {
		Schema, Order, Head, Person, Role string
		Artifacts                         []artifactRef
	}{v.Schema, v.ID, v.Head, v.Person, v.Role, refs})
}

// v2CandidateDocument resolves one published candidate reference through the
// immutable blob store and verifies the coordinator signature before any of its
// evidence is shown. A missing blob is missing evidence, not an empty result.
func (d *V2Desk) v2CandidateDocument(order V2Order, ref V2CandidateRef) (*evidence.OrderV2Candidate, error) {
	raw, err := d.Blob(ref.Digest)
	if err != nil {
		return nil, err
	}
	var seal evidence.OrderSeal
	if err = json.Unmarshal(raw, &seal); err != nil {
		return nil, errors.New("candidate evidence is not a signed record")
	}
	var document evidence.OrderV2Candidate
	keys := []ed25519.PublicKey{d.journal.pub}
	if err = evidence.VerifyOrderSeal(seal, evidence.OrderKindCandidateV2, keys, &document); err != nil {
		return nil, err
	}
	if document.OrderID != order.ID || document.Generation != ref.Generation || document.Revision > order.Revision {
		return nil, errors.New("candidate evidence names another order or generation")
	}
	return &document, nil
}

// v2ViewSources attributes every recorded contribution and links it to the
// disposition the compiled proposal recorded for it.
func v2ViewSources(f v2ViewFacts) ([]V2SourceView, []V2ExclusionView) {
	coverage := map[string]spec.V2Disposition{}
	var exclusions []V2ExclusionView
	if f.hasFrozen() {
		for _, item := range f.frozen().Coverage {
			coverage[item.Source] = item
		}
	} else if f.HasProposal {
		for _, item := range f.draft().Coverage {
			coverage[item.Source] = item
		}
	}
	examplesBySource := map[string][]string{}
	for _, example := range f.examples() {
		for _, source := range example.Sources {
			examplesBySource[source] = append(examplesBySource[source], example.ID)
		}
	}
	var sources []V2SourceView
	if request, ok, err := f.Order.Request(); err == nil && ok {
		item := coverage["request"]
		sources = append(sources, V2SourceView{
			ID: "request", Author: request.Author, Team: request.Team, Kind: "request",
			Revision: 0, At: request.At, Text: request.Text,
			Disposition: item.Kind, Reason: item.Reason, DuplicateOf: item.DuplicateOf,
			Examples: slices.Sorted(slices.Values(slices.Compact(slices.Clone(examplesBySource["request"])))),
		})
	}
	for _, id := range slices.Sorted(maps.Keys(f.Order.Inputs)) {
		contribution := f.Order.Inputs[id]
		ref := "contribution/" + id
		item := coverage[ref]
		sources = append(sources, V2SourceView{
			ID: id, Author: contribution.Author, Team: contribution.Team, Kind: contribution.Kind,
			Revision: contribution.Revision, At: contribution.At, Digest: contribution.Digest,
			Parent: contribution.Parent, Text: contribution.Text,
			Disposition: item.Kind, Reason: item.Reason, DuplicateOf: item.DuplicateOf,
			Examples: slices.Sorted(slices.Values(slices.Compact(slices.Clone(examplesBySource[ref])))),
		})
	}
	if f.hasFrozen() {
		for _, exclusion := range f.frozen().Exclusions {
			exclusions = append(exclusions, V2ExclusionView{Kind: "excluded", Reason: exclusion})
		}
	} else if f.HasProposal {
		for _, exclusion := range f.draft().Exclusions {
			exclusions = append(exclusions, V2ExclusionView{Kind: "excluded", Reason: exclusion})
		}
	}
	for _, ref := range slices.Sorted(maps.Keys(coverage)) {
		item := coverage[ref]
		if item.Kind == "excluded" || item.Kind == "context" || item.Kind == "duplicate" || item.Kind == "unresolved" {
			exclusions = append(exclusions, V2ExclusionView{
				Kind: item.Kind, Source: ref, Reason: item.Reason, DuplicateOf: item.DuplicateOf,
			})
		}
	}
	slices.SortFunc(exclusions, func(a, b V2ExclusionView) int {
		if a.Source != b.Source {
			return strings.Compare(a.Source, b.Source)
		}
		return strings.Compare(a.Kind, b.Kind)
	})
	return sources, exclusions
}

// v2ViewTasks derives each task's visible state from the phase, prerequisites
// and the signed result evidence. It never reports work as done from a green
// stage name alone.
func v2ViewTasks(f v2ViewFacts) []V2TaskView {
	examples := f.examples()
	results := f.results()
	linked := map[string][]V2ExampleView{}
	for _, example := range examples {
		for _, task := range example.Tasks {
			linked[task] = append(linked[task], V2ExampleView{ID: example.ID})
		}
	}
	failedExamples := map[string]bool{}
	missingExamples := map[string]bool{}
	pendingExamples := map[string]bool{}
	for id, result := range results {
		switch result.Status {
		case evidence.OrderV2StatusFail:
			failedExamples[id] = true
		case evidence.OrderV2StatusMissing, evidence.OrderV2StatusInconclusive:
			missingExamples[id] = true
		case evidence.OrderV2StatusPendingHuman:
			pendingExamples[id] = true
		}
	}
	pendingGates := map[string]bool{}
	for _, open := range f.Decisions.Opens {
		if packet, ok := f.Decisions.Presentations[open.SubjectDigest]; ok && packet.Checkpoint != nil {
			pendingGates[packet.Checkpoint.Checkpoint] = true
		}
	}
	var views []V2TaskView
	for _, task := range slices.SortedFunc(slices.Values(f.tasks()), func(a, b spec.V2Task) int { return strings.Compare(a.ID, b.ID) }) {
		view := V2TaskView{
			ID: task.ID, Kind: task.Kind, Owner: task.Owner, Repository: task.Repository,
			Summary: task.Summary, Risk: task.Risk, Depends: slices.Clone(task.Depends),
			Prerequisites: slices.Clone(task.Prerequisites), Reads: slices.Clone(task.Reads),
			Writes: slices.Clone(task.Writes), Artifacts: slices.Clone(task.Artifacts),
			Consumers: slices.Clone(task.Consumers), State: "waiting",
		}
		for _, example := range linked[task.ID] {
			view.Examples = append(view.Examples, example.ID)
		}
		var failedExample string
		var missingExample string
		var pendingExample string
		for _, example := range view.Examples {
			if _, ok := results[example]; !ok {
				missingExample = example
			}
			if failedExamples[example] {
				failedExample = example
			}
			if missingExamples[example] {
				missingExample = example
			}
			if pendingExamples[example] {
				pendingExample = example
			}
		}
		switch {
		case v2ClosedStage(f.Order.Stage):
			view.State, view.Reason = "closed", "the order no longer accepts work"
		case failedExample != "":
			view.State, view.Reason = "failed", "criterion "+failedExample+" failed"
		case f.CandidateErr != "":
			view.State, view.Reason = "failed", f.CandidateErr
		case f.Document != nil && missingExample != "":
			view.State, view.Reason = "missing_evidence", "criterion "+missingExample+" has no usable result"
		case f.Document != nil && pendingExample != "":
			view.State, view.Reason = "pending_judgment", "criterion "+pendingExample+" awaits a human judgment"
		case f.Document != nil && len(view.Examples) > 0:
			view.State = "verified"
		default:
			for _, gate := range task.Prerequisites {
				if pendingGates[gate] {
					view.State, view.Reason = "waiting", "prerequisite "+gate+" awaits a human decision"
					break
				}
			}
			if view.State == "waiting" && f.Order.Stage == V2StageRunning && len(task.Prerequisites) == 0 {
				view.State, view.Reason = "running", "authorized work may proceed"
			} else if view.State == "waiting" && v2EvidenceStage(f.Order.Stage) {
				view.State, view.Reason = "missing_evidence", "candidate evidence is not published"
			}
		}
		views = append(views, view)
	}
	return views
}

// v2StatusFor maps the evidence contract status to the visible status word.
func v2StatusFor(status string) string {
	switch status {
	case evidence.OrderV2StatusPass:
		return "pass"
	case evidence.OrderV2StatusFail:
		return "fail"
	case evidence.OrderV2StatusMissing:
		return "missing"
	case evidence.OrderV2StatusInconclusive:
		return "inconclusive"
	case evidence.OrderV2StatusPendingHuman:
		return "pending_human"
	default:
		return "missing"
	}
}

// v2EvidenceStage reports the phases in which missing candidate evidence is a
// hold rather than ordinary progress.
func v2EvidenceStage(stage string) bool {
	return stage == V2StageVerified || stage == V2StageTrial || stage == V2StageReview
}

// v2SafeManifest keeps only flat names the console can serve as one URL
// segment. A hostile manifest key never enters the allowlist.
func v2SafeManifest(raw map[string]string) map[string]string {
	out := map[string]string{}
	for name, digest := range raw {
		if !v2ViewNameExpr.MatchString(name) || !evidenceDigestShapePattern.MatchString(digest) {
			continue
		}
		out[name] = digest
	}
	return out
}

// v2ArtifactKind classifies one candidate manifest entry.
func v2ArtifactKind(name string) string {
	switch {
	case name == "package.bin":
		return "package"
	case name == evidence.OrderV2TrialInstructionsFile:
		return "trial"
	case strings.HasPrefix(name, "source-") && strings.HasSuffix(name, ".patch"):
		return "patch"
	case strings.HasPrefix(name, "attempt-") && strings.HasSuffix(name, ".patch"):
		return "patch"
	case strings.HasPrefix(name, "media-"):
		return "media"
	case strings.HasPrefix(name, "proof-"):
		return "proof"
	case strings.HasPrefix(name, "fixture-"):
		return "fixture"
	default:
		return ""
	}
}

func v2ArtifactVisible(kind, role string) bool {
	if kind == "proof" || kind == "fixture" {
		return role == V2RoleReviewer
	}
	return true
}

// v2MediaFor returns the sanitized derivative name for one criterion, if the
// candidate exported it.
func v2MediaFor(manifest map[string]string, criterion string) string {
	prefix := "media-" + criterion + "."
	for _, name := range slices.Sorted(maps.Keys(manifest)) {
		if strings.HasPrefix(name, prefix) && !strings.Contains(strings.TrimPrefix(name, prefix), "/") {
			return name
		}
	}
	return ""
}

// v2ViewExamples pairs each promised behavior with its public expectation and
// the signed observation, and binds a manual criterion to its immutable
// decision subject separately from the current journal head.
func v2ViewExamples(f v2ViewFacts) []V2ExampleView {
	manifest := map[string]string{}
	if f.Document != nil {
		manifest = v2SafeManifest(f.Document.Manifest)
	}
	results := f.results()
	var views []V2ExampleView
	for _, example := range f.examples() {
		view := V2ExampleView{
			ID: example.ID, Sources: slices.Clone(example.Sources), Requirement: example.Requirement,
			Given: example.Given, When: example.When, Then: example.Then, Check: example.Check.Family,
			Expected: example.Expected, Unit: example.Unit, Tasks: slices.Clone(example.Tasks),
			ProposedTest: example.ProposedTest,
		}
		if result, ok := results[example.ID]; ok {
			view.Status, view.Observed, view.ObservedUnit = v2StatusFor(result.Status), result.Actual, result.Unit
			if result.Proof != "" {
				if _, exported := manifest[result.Proof]; exported && f.Role == V2RoleReviewer {
					view.Proof = result.Proof
				} else if exported {
					view.ProofRestricted = true
				}
			}
			if media := v2MediaFor(manifest, example.ID); media != "" {
				view.Media = media
			}
		} else {
			assignment := f.manualAssignment(example.ID)
			switch {
			case assignment.ID != "" && assignment.Retired == "" && !assignment.Resolved:
				view.Status = "pending_human"
			case f.Document != nil || v2EvidenceStage(f.Order.Stage):
				view.Status = "missing"
			default:
				view.Status = "waiting"
			}
		}
		if binding, ok := f.frozen().Checks[example.ID]; ok && f.Role == V2RoleReviewer {
			view.ManualRole = binding.ManualRole
			view.Rubric = binding.Rubric
		}
		if assignment := f.manualAssignment(example.ID); assignment.ID != "" {
			view.DecisionSubject = assignment.SubjectDigest
		}
		views = append(views, view)
	}
	return views
}

// v2ViewJudgments lists the exact manual obligations, their owners and whether
// a recorded vote or correction already settled them.
func v2ViewJudgments(f v2ViewFacts) []V2JudgmentView {
	var views []V2JudgmentView
	for _, id := range slices.Sorted(maps.Keys(f.Decisions.Assignments)) {
		assignment := f.Decisions.Assignments[id]
		for _, example := range assignment.Manual {
			status := "pending"
			switch {
			case assignment.Retired != "":
				status = "retired"
			case assignment.Resolved:
				status = "decided"
			}
			if f.sampleCorrection(assignment.SubjectDigest) {
				status = "corrected"
			}
			view := V2JudgmentView{
				Example: example, Role: assignment.Role, Subject: assignment.SubjectDigest,
				Owner: assignment.Owner, Alternates: slices.Clone(assignment.Alternates),
				Deadline: v2AssignmentDeadline(f.Decisions, assignment.ID), Status: status,
			}
			if f.Role == V2RoleReviewer {
				if binding, ok := f.frozen().Checks[example]; ok {
					view.Rubric = binding.Rubric
				}
			}
			views = append(views, view)
		}
	}
	slices.SortFunc(views, func(a, b V2JudgmentView) int {
		if a.Example != b.Example {
			return strings.Compare(a.Example, b.Example)
		}
		return strings.Compare(a.Role, b.Role)
	})
	return views
}

func (f v2ViewFacts) sampleCorrection(subject string) bool {
	for _, correction := range f.Decisions.Corrections {
		if correction.SubjectDigest == subject {
			return true
		}
	}
	return false
}

func v2AssignmentDeadline(state V2DecisionState, assignment string) time.Time {
	var at time.Time
	for _, delivery := range state.Deliveries {
		if delivery.Assignment != assignment || delivery.Retired != "" {
			continue
		}
		if at.IsZero() || delivery.Deadline.Before(at) {
			at = delivery.Deadline
		}
	}
	return at
}

// v2ViewOwners lists the primary owner and alternates for one subject.
func v2ViewOwners(f v2ViewFacts, subject string) []V2OwnerView {
	seen := map[string]bool{}
	var owners []V2OwnerView
	add := func(owner V2OwnerView) {
		key := owner.Person + "\x00" + owner.Role + "\x00" + fmt.Sprint(owner.Alternate)
		if owner.Person == "" || seen[key] {
			return
		}
		seen[key] = true
		owners = append(owners, owner)
	}
	for _, id := range slices.Sorted(maps.Keys(f.Decisions.Assignments)) {
		assignment := f.Decisions.Assignments[id]
		if assignment.SubjectDigest != subject {
			continue
		}
		deadline := v2AssignmentDeadline(f.Decisions, assignment.ID)
		add(V2OwnerView{Person: assignment.Owner, Role: assignment.Role, Deadline: deadline})
		for _, alternate := range assignment.Alternates {
			add(V2OwnerView{Person: alternate, Role: assignment.Role, Alternate: true, Deadline: deadline})
		}
	}
	slices.SortFunc(owners, func(a, b V2OwnerView) int {
		if a.Person != b.Person {
			return strings.Compare(a.Person, b.Person)
		}
		return strings.Compare(a.Role, b.Role)
	})
	return owners
}

// v2ViewDecisions groups assignments by subject and shows the recorded winner
// when a repeated or settled decision already closed that subject.
func v2ViewDecisions(f v2ViewFacts) ([]V2DecisionView, *V2DecisionView) {
	bySubject := map[string]*V2DecisionView{}
	touch := func(subject string) *V2DecisionView {
		if view, ok := bySubject[subject]; ok {
			return view
		}
		view := &V2DecisionView{Subject: subject, Status: "pending"}
		bySubject[subject] = view
		return view
	}
	purpose := map[string]string{}
	roles := map[string][]string{}
	required := map[string]int{}
	counted := map[string]int{}
	for _, id := range slices.Sorted(maps.Keys(f.Decisions.Assignments)) {
		assignment := f.Decisions.Assignments[id]
		view := touch(assignment.SubjectDigest)
		purpose[assignment.SubjectDigest] = string(assignment.Purpose)
		roles[assignment.SubjectDigest] = append(roles[assignment.SubjectDigest], assignment.Role)
		required[assignment.SubjectDigest] += assignment.Requires
		counted[assignment.SubjectDigest] += len(f.Decisions.Votes[id])
		if assignment.Resolved && view.Status == "pending" {
			view.Status = "settled"
		}
		if assignment.Retired != "" {
			view.Retired++
		}
	}
	for _, open := range f.Decisions.Opens {
		view := touch(open.SubjectDigest)
		purpose[open.SubjectDigest] = string(open.Purpose)
		roles[open.SubjectDigest] = append(roles[open.SubjectDigest], open.Roles...)
		view.Status = "pending"
	}
	handled := map[string][]V2HandledDecision{}
	for _, decision := range f.Decisions.Handled {
		if decision.SubjectDigest == "" {
			continue
		}
		handled[decision.SubjectDigest] = append(handled[decision.SubjectDigest], decision)
	}
	corrections := map[string][]string{}
	for _, correction := range f.Decisions.Corrections {
		if correction.SubjectDigest != "" {
			corrections[correction.SubjectDigest] = append(corrections[correction.SubjectDigest], correction.ID)
		}
	}
	var views []V2DecisionView
	for _, subject := range slices.Sorted(maps.Keys(bySubject)) {
		view := bySubject[subject]
		view.Purpose = purpose[subject]
		view.Roles = slices.Sorted(slices.Values(slices.Compact(roles[subject])))
		view.Required, view.Counted = required[subject], counted[subject]
		view.Owners = v2ViewOwners(f, subject)
		view.Deadline = v2SubjectDeadline(f.Decisions, subject)
		view.Corrections = slices.Sorted(slices.Values(corrections[subject]))
		if entries := handled[subject]; len(entries) > 0 {
			slices.SortFunc(entries, func(a, b V2HandledDecision) int {
				if !a.At.Equal(b.At) {
					return a.At.Compare(b.At)
				}
				return strings.Compare(a.EventID, b.EventID)
			})
			winner := entries[len(entries)-1]
			for _, entry := range entries {
				if entry.Complete {
					winner = entry
				}
			}
			view.Handled = len(entries)
			view.Winner = &V2WinnerView{
				Verdict: winner.Verdict, Resolution: winner.Resolution,
				EventID: winner.EventID, Complete: winner.Complete, At: winner.At,
			}
			if winner.Complete {
				view.Status, view.Verdict, view.Resolution = "settled", winner.Verdict, winner.Resolution
			}
		}
		view.Actions = f.decisionActions(subject)
		views = append(views, *view)
	}
	slices.SortFunc(views, func(a, b V2DecisionView) int {
		if (a.Status == "pending") != (b.Status == "pending") {
			if a.Status == "pending" {
				return -1
			}
			return 1
		}
		if !a.Deadline.Equal(b.Deadline) {
			if a.Deadline.IsZero() {
				return 1
			}
			if b.Deadline.IsZero() {
				return -1
			}
			return a.Deadline.Compare(b.Deadline)
		}
		return strings.Compare(a.Subject, b.Subject)
	})
	var current *V2DecisionView
	for i := range views {
		if views[i].Status == "pending" {
			copied := views[i]
			current = &copied
			break
		}
	}
	if current == nil && len(views) > 0 {
		copied := views[len(views)-1]
		current = &copied
	}
	return views, current
}

func v2SubjectDeadline(state V2DecisionState, subject string) time.Time {
	var at time.Time
	for _, delivery := range state.Deliveries {
		if delivery.SubjectDigest != subject || delivery.Retired != "" {
			continue
		}
		if at.IsZero() || delivery.Deadline.Before(at) {
			at = delivery.Deadline
		}
	}
	return at
}

// v2MayReviewSubject reports whether this person can act on the subject.
func (d *V2Desk) v2MayReviewSubject(proposal V2ProposalState, state V2DecisionState, user, subject string) bool {
	person := d.policy.Approvals.People[user]
	for id, assignment := range state.Assignments {
		if assignment.SubjectDigest != subject {
			continue
		}
		if assignment.Owner == user || slices.Contains(assignment.Alternates, user) {
			return true
		}
		for _, vote := range state.Votes[id] {
			if vote.Principal == user {
				return true
			}
		}
		if slices.Contains(person.Roles, V2RoleReviewer) && v2RoleHolder(proposal.Envelope, user, assignment.Role) {
			return true
		}
	}
	return false
}

// decisionActions names the actions this reader can take through the operator
// gateway. It deliberately returns no URL, token or link.
func (f v2ViewFacts) decisionActions(subject string) []V2ActionView {
	if f.Role != V2RoleReviewer {
		return nil
	}
	var roles []string
	for _, id := range slices.Sorted(maps.Keys(f.Decisions.Assignments)) {
		assignment := f.Decisions.Assignments[id]
		if assignment.SubjectDigest != subject {
			continue
		}
		assigned := assignment.Owner == f.User || slices.Contains(assignment.Alternates, f.User)
		voted := false
		for _, vote := range f.Decisions.Votes[id] {
			if vote.Principal == f.User {
				voted = true
			}
		}
		if assigned || voted || (f.ReviewerRole && v2RoleHolder(f.Proposal.Envelope, f.User, assignment.Role)) {
			roles = append(roles, assignment.Role)
		}
	}
	slices.Sort(roles)
	roles = slices.Compact(roles)
	actions := make([]V2ActionView, 0, len(roles))
	for _, role := range roles {
		actions = append(actions, V2ActionView{Kind: "decide", Role: role, Subject: subject})
	}
	return actions
}

// v2ViewActions lists the eligible gateway actions at the top of the view. The
// gateway delivers every challenge outside this console.
func v2ViewActions(f v2ViewFacts) []V2ActionView {
	var actions []V2ActionView
	if f.Role == V2RoleReviewer || f.Role == V2RoleContributor || f.Role == V2RoleReader {
		actions = append(actions, V2ActionView{Kind: "contribute"})
	}
	for _, open := range f.Decisions.Opens {
		actions = append(actions, f.decisionActions(open.SubjectDigest)...)
	}
	if f.Role == V2RoleTrial && f.HasCandidate {
		actions = append(actions, V2ActionView{Kind: "trial", Subject: f.Current.Digest})
	}
	slices.SortFunc(actions, func(a, b V2ActionView) int {
		if a.Kind != b.Kind {
			return strings.Compare(a.Kind, b.Kind)
		}
		if a.Role != b.Role {
			return strings.Compare(a.Role, b.Role)
		}
		return strings.Compare(a.Subject, b.Subject)
	})
	return actions
}

// v2ViewSpend reports the per-order ledger. An unreadable unit is marked
// unknown rather than being shown as zero spend.
func v2ViewSpend(f v2ViewFacts) V2SpendView {
	view := V2SpendView{Expires: f.Order.Expires}
	budget, err := v2OrderBudget(&f.Order)
	if err != nil {
		view.Unknown = true
	} else {
		view.SettledMicros = budget.SettledMicros
		view.CeilingMicros = budget.CeilingMicros
		view.Reservations = len(budget.Reservations)
		view.Phases = maps.Clone(budget.PhaseSettled)
		open, _, openErr := budget.openMicros()
		if openErr != nil {
			view.Unknown = true
		} else {
			view.OpenMicros = open
		}
	}
	if f.hasFrozen() {
		view.EstimatedMicros = f.frozen().Cost.Total()
		if view.CeilingMicros == 0 {
			view.CeilingMicros = f.Proposal.Envelope.Budget.TotalMicros
		}
	}
	if view.CeilingMicros == 0 {
		view.CeilingMicros = f.Proposal.Envelope.Limits.MaxCostMicros
	}
	view.RemainingMicros = view.CeilingMicros - view.SettledMicros - view.OpenMicros
	if view.RemainingMicros < 0 {
		view.RemainingMicros = 0
	}
	return view
}

// v2ViewDeadlines collects order, grant and decision time limits in one list.
func v2ViewDeadlines(f v2ViewFacts) []V2DeadlineView {
	var deadlines []V2DeadlineView
	now := f.Now
	if !f.Order.Expires.IsZero() {
		deadlines = append(deadlines, V2DeadlineView{
			Kind: "order", Subject: f.Order.ID, At: f.Order.Expires, Expired: !now.Before(f.Order.Expires),
		})
	}
	for _, subject := range slices.Sorted(maps.Keys(f.Decisions.Grants)) {
		grant := f.Decisions.Grants[subject]
		deadlines = append(deadlines, V2DeadlineView{
			Kind: "grant", Subject: grant.SubjectDigest,
			Owner: strings.Join(grant.Principals, ", "), At: grant.Expires, Expired: !now.Before(grant.Expires),
		})
	}
	for _, open := range f.Decisions.Opens {
		deadline := v2SubjectDeadline(f.Decisions, open.SubjectDigest)
		if deadline.IsZero() {
			continue
		}
		owners := v2ViewOwners(f, open.SubjectDigest)
		names := make([]string, 0, len(owners))
		for _, owner := range owners {
			names = append(names, owner.Person)
		}
		deadlines = append(deadlines, V2DeadlineView{
			Kind: "decision", Subject: open.SubjectDigest, Owner: strings.Join(names, ", "),
			At: deadline, Expired: !now.Before(deadline),
		})
	}
	slices.SortFunc(deadlines, func(a, b V2DeadlineView) int {
		if !a.At.Equal(b.At) {
			return a.At.Compare(b.At)
		}
		if a.Kind != b.Kind {
			return strings.Compare(a.Kind, b.Kind)
		}
		return strings.Compare(a.Subject, b.Subject)
	})
	return deadlines
}

// v2ViewCorrections retains sample corrections and the corrections a later
// candidate must still carry.
func v2ViewCorrections(f v2ViewFacts) []V2CorrectionView {
	seen := map[string]bool{}
	var views []V2CorrectionView
	for _, correction := range f.Decisions.Corrections {
		seen[correction.ID] = true
		views = append(views, V2CorrectionView{
			ID: correction.ID, Kind: "sample", Checkpoint: correction.Checkpoint,
			Subject: correction.SubjectDigest, Text: correction.Text,
			ScopeChange: correction.ScopeChange, Pending: correction.Pending, At: correction.At,
		})
	}
	if f.Document != nil {
		for _, id := range f.Document.Corrections {
			if seen[id] {
				continue
			}
			seen[id] = true
			views = append(views, V2CorrectionView{ID: id, Kind: "retained"})
		}
	}
	slices.SortFunc(views, func(a, b V2CorrectionView) int {
		if !a.At.Equal(b.At) && !a.At.IsZero() && !b.At.IsZero() {
			return a.At.Compare(b.At)
		}
		return strings.Compare(a.ID, b.ID)
	})
	return views
}

// v2ViewCandidates records every published generation and the current one.
func v2ViewCandidates(f v2ViewFacts, history []V2CandidateRef) ([]V2CandidateView, *V2CandidateView) {
	if len(history) == 0 && f.HasCandidate {
		history = []V2CandidateRef{f.Current}
	}
	var views []V2CandidateView
	for _, ref := range history {
		view := V2CandidateView{
			Digest: ref.Digest, Generation: ref.Generation, At: ref.At,
			Disposition: ref.Disposition, Current: f.HasCandidate && ref.Digest == f.Current.Digest && ref.Generation == f.Current.Generation,
		}
		if view.Current && f.Document != nil {
			view.Sealed = true
			view.Package = f.Document.PackageDigest
			view.TrialInstructions = f.Document.TrialInstructions
			view.Phases = map[string]string{}
			for _, phase := range slices.Sorted(maps.Keys(f.Document.Phases)) {
				view.Phases[phase] = f.Document.Phases[phase].Outcome
			}
			for _, result := range f.Document.Results {
				switch result.Status {
				case evidence.OrderV2StatusFail:
					view.Failed = true
				case evidence.OrderV2StatusMissing, evidence.OrderV2StatusInconclusive:
					view.Missing = append(view.Missing, result.ID)
				}
			}
			slices.Sort(view.Missing)
			if view.Missing == nil {
				view.Missing = []string{}
			}
		}
		views = append(views, view)
	}
	slices.SortFunc(views, func(a, b V2CandidateView) int {
		if a.Generation != b.Generation {
			if a.Generation < b.Generation {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Digest, b.Digest)
	})
	if len(views) == 0 {
		return nil, nil
	}
	current := views[len(views)-1]
	for i := range views {
		if views[i].Current {
			copied := views[i]
			current = copied
			break
		}
	}
	for i := range views {
		if views[i].Digest == current.Digest && views[i].Generation == current.Generation {
			views[i].Current = true
		}
	}
	return views, &current
}

// v2ViewTrial exposes the sealed trial instructions to every read class. Raw
// proof and fixture files stay reviewer-only.
func v2ViewTrial(f v2ViewFacts, allow []V2ArtifactView) *V2TrialView {
	if !f.HasCandidate && !v2EvidenceStage(f.Order.Stage) && f.Order.Stage != V2StageTrial {
		return nil
	}
	view := &V2TrialView{Reason: "trial instructions are not published"}
	for _, artifact := range allow {
		if artifact.Kind != "trial" {
			continue
		}
		copied := artifact
		view.Instructions, view.Available, view.Reason = &copied, true, ""
		break
	}
	return view
}

// v2ProposalExport is the public proposal a reader may download. It carries
// public expectations only; private check bindings never enter it.
type v2ProposalExport struct {
	Schema          string              `json:"schema"`
	ScopeDigest     string              `json:"scope_digest,omitempty"`
	DraftDigest     string              `json:"draft_digest,omitempty"`
	DiscoveryDigest string              `json:"discovery_digest,omitempty"`
	Goal            V2GoalView          `json:"goal"`
	Sources         []V2SourceView      `json:"sources,omitempty"`
	Exclusions      []V2ExclusionView   `json:"exclusions,omitempty"`
	Tasks           []V2TaskView        `json:"tasks,omitempty"`
	Examples        []V2ExampleView     `json:"examples,omitempty"`
	Checkpoints     []spec.V2Checkpoint `json:"checkpoints,omitempty"`
	Questions       []spec.V2Question   `json:"questions,omitempty"`
	Gaps            []spec.V2Gap        `json:"gaps,omitempty"`
	Risks           []string            `json:"risks,omitempty"`
	Limits          spec.V2Limits       `json:"limits"`
	Budget          spec.V2Budget       `json:"budget"`
	EstimatedCost   spec.V2Cost         `json:"estimated_cost"`
	MaxRisk         string              `json:"max_risk,omitempty"`
}

// v2ViewArtifacts builds the exact role-filtered allowlist and the bytes the
// projection renders itself. The order of entries is normalized by the caller
// before the projection digest is sealed.
func (d *V2Desk) v2ViewArtifacts(f v2ViewFacts, view V2TeamView) (map[string][]byte, []V2ArtifactView, map[string]string) {
	generated := map[string][]byte{}
	var allow []V2ArtifactView
	addGenerated := func(name, kind, subject string, data []byte) {
		if len(data) == 0 || !v2ViewNameExpr.MatchString(name) {
			return
		}
		generated[name] = data
		allow = append(allow, V2ArtifactView{
			Name: name, Digest: digestOfBytes(data), Size: len(data), Kind: kind, Subject: subject,
		})
	}
	if data, err := json.Marshal(view.Goal); err == nil {
		addGenerated("request.json", "request", "", data)
	}
	export := v2ProposalExport{
		Schema: V2ViewSchema, ScopeDigest: f.Proposal.Frozen.Digest, DraftDigest: f.Proposal.Draft.Digest,
		DiscoveryDigest: f.Proposal.DiscoveryDigest, Goal: view.Goal, Sources: view.Sources,
		Exclusions: view.Exclusions, Tasks: view.Tasks, Examples: view.Examples,
		Checkpoints: f.checkpoints(), Questions: v2ViewQuestions(f), Gaps: v2ViewGaps(f),
		Risks: v2ViewRisks(f), Limits: f.Proposal.Envelope.Limits, Budget: f.Proposal.Envelope.Budget,
		EstimatedCost: f.frozen().Cost, MaxRisk: f.frozen().MaxRisk,
	}
	if data, err := json.Marshal(export); err == nil {
		addGenerated("proposal.json", "proposal", "", data)
	}
	if data, err := json.Marshal(view.Decisions); err == nil {
		addGenerated("decisions.json", "decisions", "", data)
	}
	manifest := map[string]string{}
	if f.Document != nil {
		manifest = v2SafeManifest(f.Document.Manifest)
	}
	if f.Role == V2RoleReviewer {
		for _, subject := range slices.Sorted(maps.Keys(f.Decisions.Presentations)) {
			if !d.v2MayReviewSubject(f.Proposal, f.Decisions, f.User, subject) {
				continue
			}
			packet, ok := f.Decisions.Presentations[subject]
			if !ok || !v2PresentationSealed(packet) {
				continue
			}
			data, err := json.Marshal(packet)
			if err != nil {
				continue
			}
			name := "packet-" + strings.TrimPrefix(packet.SubjectDigest, "sha256:") + ".json"
			addGenerated(name, "packet", packet.SubjectDigest, data)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(manifest)) {
		kind := v2ArtifactKind(name)
		if kind == "" || !v2ArtifactVisible(kind, f.Role) {
			continue
		}
		allow = append(allow, V2ArtifactView{Name: name, Digest: manifest[name], Kind: kind})
	}
	return generated, allow, manifest
}

// v2PresentationSealed re-derives the stored packet digest. A packet that does
// not match its own seal is never exported.
func v2PresentationSealed(packet V2DecisionPresentation) bool {
	copied := packet
	copied.Digest = ""
	return packet.Digest != "" && packet.Digest == digestOf(copied)
}

func v2ViewQuestions(f v2ViewFacts) []spec.V2Question {
	if f.hasFrozen() {
		return f.frozen().Questions
	}
	return f.draft().Questions
}

func v2ViewGaps(f v2ViewFacts) []spec.V2Gap {
	if f.hasFrozen() {
		return f.frozen().Gaps
	}
	return f.draft().Gaps
}

func v2ViewRisks(f v2ViewFacts) []string {
	if f.hasFrozen() {
		return f.frozen().Risks
	}
	return f.draft().Risks
}

// v2ViewState derives the visible state and every hold. The kinds are stable
// words the console renders: waiting, running, failed, missing_evidence,
// pending_judgment, blocked, expired and closed.
func v2ViewState(f v2ViewFacts, view V2TeamView) (V2StateView, []V2HoldView) {
	capability := f.Proposal.Envelope.CapabilityOwner
	if capability == "" {
		capability = "operator"
	}
	roleOwner := func(role string) []V2OwnerView {
		if role == "" {
			role = "operator"
		}
		return []V2OwnerView{{Role: role}}
	}
	var holds []V2HoldView
	seen := map[string]bool{}
	add := func(hold V2HoldView) {
		key := hold.Kind + "\x00" + hold.Subject + "\x00" + hold.Detail
		if hold.Detail == "" || seen[key] {
			return
		}
		seen[key] = true
		if len(holds) < v2ViewMaxHolds {
			holds = append(holds, hold)
		}
	}
	if f.CandidateErr != "" {
		add(V2HoldView{Kind: "failed", Detail: f.CandidateErr, Owners: roleOwner(capability)})
	}
	if f.Document != nil {
		for _, result := range f.Document.Results {
			if result.Status == evidence.OrderV2StatusFail {
				add(V2HoldView{
					Kind: "failed", Subject: result.ID,
					Detail: "criterion " + result.ID + " failed its mandatory check",
					Owners: v2OwnersOr(f.taskOwners(result.ID), roleOwner(capability)),
				})
			}
		}
		for _, phase := range slices.Sorted(maps.Keys(f.Document.Phases)) {
			if f.Document.Phases[phase].Outcome == evidence.OrderV2PhaseFail {
				add(V2HoldView{
					Kind: "failed", Subject: phase, Detail: "qualification phase " + phase + " failed",
					Owners: roleOwner(capability),
				})
			}
		}
	}
	for _, eventID := range slices.Sorted(maps.Keys(f.Order.Actions)) {
		receipt := f.Order.Actions[eventID]
		if strings.HasPrefix(receipt.Outcome, "failed:") {
			add(V2HoldView{
				Kind: "failed", Subject: receipt.EventID,
				Detail: "recorded action failed: " + strings.TrimPrefix(receipt.Outcome, "failed:"),
				Owners: roleOwner(capability),
			})
		}
	}
	for _, change := range f.Order.History {
		if strings.HasPrefix(change.Reason, "failed:") {
			add(V2HoldView{
				Kind: "failed", Subject: change.EventID,
				Detail: "recorded transition failed: " + strings.TrimPrefix(change.Reason, "failed:"),
				Owners: roleOwner(capability),
			})
		}
	}
	for _, open := range f.Decisions.Opens {
		owners := v2ViewOwners(f, open.SubjectDigest)
		roles := strings.Join(open.Roles, ", ")
		fallbackRole := "operator"
		if len(open.Roles) > 0 {
			fallbackRole = open.Roles[0]
		}
		add(V2HoldView{
			Kind: "pending_judgment", Subject: open.SubjectDigest,
			Detail:   string(open.Purpose) + " decision is waiting for " + roles,
			Owners:   v2OwnersOr(owners, roleOwner(fallbackRole)),
			Deadline: v2SubjectDeadline(f.Decisions, open.SubjectDigest),
		})
	}
	if f.Order.Hold != "" {
		kind, detail, owners := f.orderHold()
		add(V2HoldView{Kind: kind, Detail: detail, Owners: owners})
	}
	if f.HasProposal {
		for index, blocker := range f.draft().Blockers {
			if index == 8 {
				add(V2HoldView{
					Kind: "blocked", Detail: "additional blockers are recorded in proposal.json",
					Owners: roleOwner(capability),
				})
				break
			}
			add(V2HoldView{Kind: "blocked", Detail: blocker, Owners: roleOwner(capability)})
		}
		if f.draft().EvidenceIncomplete {
			reasons := strings.Join(f.draft().EvidenceReasons, "; ")
			if reasons == "" {
				reasons = "discovery could not read every approved path"
			}
			add(V2HoldView{Kind: "missing_evidence", Detail: "discovery evidence is incomplete: " + reasons, Owners: roleOwner(capability)})
		}
	}
	if !f.HasCandidate && v2EvidenceStage(f.Order.Stage) {
		add(V2HoldView{Kind: "missing_evidence", Detail: "candidate evidence is not published", Owners: roleOwner(capability)})
	}
	if f.HasCandidate && f.Document == nil && f.CandidateErr == "" {
		add(V2HoldView{Kind: "missing_evidence", Detail: "the published candidate record is not available", Owners: roleOwner(capability)})
	}
	if f.Document != nil {
		for _, result := range f.Document.Results {
			if result.Status == evidence.OrderV2StatusMissing || result.Status == evidence.OrderV2StatusInconclusive {
				add(V2HoldView{
					Kind: "missing_evidence", Subject: result.ID,
					Detail: "criterion " + result.ID + " is " + strings.ToLower(result.Status),
					Owners: roleOwner(capability),
				})
			}
		}
	}
	for _, correction := range f.Decisions.Corrections {
		if !correction.Pending {
			continue
		}
		add(V2HoldView{
			Kind: "pending_judgment", Subject: correction.SubjectDigest,
			Detail: "correction " + correction.ID + " keeps integration paused: " + correction.Text,
			Owners: v2OwnersOr(f.checkpointOwners(correction.Checkpoint), roleOwner("operator")),
		})
	}
	if f.Order.Stage == V2StageTrial && (view.Trial == nil || !view.Trial.Available) {
		add(V2HoldView{Kind: "missing_evidence", Detail: "trial instructions are not published", Owners: roleOwner(capability)})
	}
	if !f.Order.Expires.IsZero() && !f.Now.Before(f.Order.Expires) && !v2ClosedStage(f.Order.Stage) {
		var owners []V2OwnerView
		for _, grant := range f.Decisions.Grants {
			for _, principal := range grant.Principals {
				owners = append(owners, V2OwnerView{Person: principal, Role: "owner"})
			}
		}
		add(V2HoldView{
			Kind: "expired", Detail: "the approved authority expired at " + f.Order.Expires.UTC().Format(time.RFC3339),
			Owners: v2OwnersOr(owners, roleOwner("owner")),
		})
	}
	if f.Order.Stage == V2StageHeld && len(holds) == 0 {
		add(V2HoldView{Kind: "blocked", Detail: "the order is held without a recorded reason", Owners: roleOwner(capability)})
	}
	rank := map[string]int{
		"failed": 0, "pending_judgment": 1, "missing_evidence": 2,
		"expired": 3, "blocked": 4, "waiting": 5,
	}
	slices.SortFunc(holds, func(a, b V2HoldView) int {
		if rank[a.Kind] != rank[b.Kind] {
			if rank[a.Kind] < rank[b.Kind] {
				return -1
			}
			return 1
		}
		if a.Subject != b.Subject {
			return strings.Compare(a.Subject, b.Subject)
		}
		return strings.Compare(a.Detail, b.Detail)
	})
	if v2ClosedStage(f.Order.Stage) {
		return V2StateView{Class: "closed"}, holds
	}
	state := V2StateView{Class: "waiting"}
	for _, hold := range holds {
		switch hold.Kind {
		case "failed":
			return V2StateView{Class: "failed", Reason: hold.Detail}, holds
		}
	}
	for _, hold := range holds {
		if hold.Kind == "pending_judgment" {
			state = V2StateView{Class: "pending_judgment", Reason: hold.Detail}
			break
		}
	}
	if state.Class == "waiting" {
		for _, hold := range holds {
			if hold.Kind == "missing_evidence" {
				state = V2StateView{Class: "missing_evidence", Reason: hold.Detail}
				break
			}
		}
	}
	if state.Class == "waiting" {
		for _, hold := range holds {
			if hold.Kind == "expired" {
				state = V2StateView{Class: "expired", Reason: hold.Detail}
				break
			}
		}
	}
	if state.Class == "waiting" && f.Order.Stage == V2StageRunning {
		return V2StateView{Class: "running", Reason: "authorized work is in progress"}, holds
	}
	if state.Class == "waiting" && len(holds) > 0 && holds[0].Kind == "blocked" {
		state.Reason = holds[0].Detail
	}
	return state, holds
}

func v2OwnersOr(owners, fallback []V2OwnerView) []V2OwnerView {
	if len(owners) > 0 {
		return owners
	}
	return fallback
}

// orderHold classifies the recorded order hold and names who can clear it.
func (f v2ViewFacts) orderHold() (string, string, []V2OwnerView) {
	hold := f.Order.Hold
	if id, ok := strings.CutPrefix(hold, "checkpoint-correction:"); ok {
		for _, correction := range f.Decisions.Corrections {
			if correction.ID != id {
				continue
			}
			return "pending_judgment", "correction " + id + " keeps integration paused: " + correction.Text,
				v2OwnersOr(f.checkpointOwners(correction.Checkpoint), roleOwnerFallback())
		}
		return "pending_judgment", "a sample correction keeps integration paused",
			v2OwnersOr(f.checkpointOwners(""), roleOwnerFallback())
	}
	if subject, ok := strings.CutPrefix(hold, "decision:"); ok {
		return "pending_judgment", "decision " + subject + " keeps affected work paused",
			v2OwnersOr(v2ViewOwners(f, subject), roleOwnerFallback())
	}
	switch {
	case strings.HasPrefix(hold, "failed:"):
		return "failed", strings.TrimPrefix(hold, "failed:"), roleOwnerFallback()
	case strings.HasPrefix(hold, "missing:"):
		return "missing_evidence", strings.TrimPrefix(hold, "missing:"), roleOwnerFallback()
	case strings.HasPrefix(hold, "waiting:"):
		return "waiting", strings.TrimPrefix(hold, "waiting:"), roleOwnerFallback()
	default:
		return "blocked", hold, roleOwnerFallback()
	}
}

func roleOwnerFallback() []V2OwnerView { return []V2OwnerView{{Role: "operator"}} }

func (f v2ViewFacts) checkpointOwners(checkpoint string) []V2OwnerView {
	for _, gate := range f.checkpoints() {
		if gate.ID == checkpoint && gate.Owner != "" {
			return []V2OwnerView{{Person: gate.Owner}}
		}
	}
	return nil
}

func (f v2ViewFacts) taskOwners(criterion string) []V2OwnerView {
	owners := map[string]V2OwnerView{}
	for _, example := range f.examples() {
		if example.ID != criterion {
			continue
		}
		for _, id := range example.Tasks {
			for _, task := range f.tasks() {
				if task.ID == id && task.Owner != "" {
					owners[task.Owner] = V2OwnerView{Person: task.Owner}
				}
			}
		}
	}
	out := make([]V2OwnerView, 0, len(owners))
	for _, name := range slices.Sorted(maps.Keys(owners)) {
		out = append(out, owners[name])
	}
	return out
}

// v2ViewMissing summarizes evidence gaps without pretending they are results.
func v2ViewMissing(f v2ViewFacts, view V2TeamView) []string {
	missing := []string{}
	add := func(reason string) {
		if reason != "" && !slices.Contains(missing, reason) {
			missing = append(missing, reason)
		}
	}
	if !f.HasProposal {
		add("no compiled proposal is recorded")
	}
	if f.HasProposal && f.draft().EvidenceIncomplete {
		add("discovery evidence is incomplete")
	}
	if f.HasProposal && len(f.draft().Blockers) > 0 {
		add("the draft proposal still has blockers")
	}
	if !f.HasCandidate && v2EvidenceStage(f.Order.Stage) {
		add("candidate evidence is not published")
	}
	if f.HasCandidate && f.Document == nil && f.CandidateErr == "" {
		add("the published candidate record is not available")
	}
	for _, example := range view.Examples {
		if example.ProofRestricted {
			add("reviewer-only proof is withheld for this role")
			break
		}
	}
	if view.Trial != nil && !view.Trial.Available {
		add(view.Trial.Reason)
	}
	if view.Spend.Unknown {
		add("order spend is unreadable")
	}
	slices.Sort(missing)
	return missing
}

// V2Attachment resolves one name from the exact projection allowlist. The
// console calls it only after it re-derived the projection for the verified
// reader, so a stale projection, a guessed reviewer-only name or a substituted
// subject fails closed.
func (d *V2Desk) V2Attachment(view V2TeamView, name, subject string) ([]byte, error) {
	if view.ID == "" || view.Head == "" || view.Projection == "" || !v2ViewNameExpr.MatchString(name) {
		return nil, ErrV2ViewArtifact
	}
	for _, artifact := range view.Artifacts {
		if artifact.Name != name {
			continue
		}
		if artifact.Subject != subject {
			return nil, ErrV2ViewArtifact
		}
		if data, ok := view.generated[name]; ok {
			return data, nil
		}
		if view.manifest[name] != artifact.Digest {
			return nil, ErrV2ViewArtifact
		}
		raw, err := d.Blob(artifact.Digest)
		if err != nil {
			return nil, err
		}
		if digestOfBytes(raw) != artifact.Digest {
			return nil, errors.New("V2 evidence blob changed")
		}
		return raw, nil
	}
	return nil, ErrV2ViewArtifact
}
