package evidence

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strings"
	"time"
)

// The V2 order evidence contract is a separate signed wire format for the
// industrial work order V2 path. It never reinterprets a V1 document and no V1
// reader selects a V2 kind.
//
// # Wire format
//
// A protected V2 export is an OrderV2Bundle. Every document in it is an
// OrderSeal with one of the V2 kinds below, so the signed domain string is
// "esf.order-evidence/v1/<kind>/ed25519". The kinds are distinct from the V1
// "scope", "candidate" and "receipt" kinds and from each other:
//
//   - scope_v2: OrderV2Scope, the authorized review subject.
//   - candidate_v2: OrderV2Candidate, the sealed assembled package and proof.
//   - trial_v2: OrderV2Trial, one reviewer session receipt for that candidate.
//   - disposition_v2: OrderV2Disposition, one winning acceptance, return or
//     rejection for that candidate.
//   - checkpoint_v2: OrderV2Checkpoint, the external freshness anchor.
//
// Attachments are the exported bytes named by the candidate manifest. Raw
// media proof stays private: only its digest crosses in ProofManifest, while a
// sanitized derivative is exported and bound by OrderV2MediaBinding. Per-file
// naming is fixed by this package so the factory and the offline verifier
// cannot drift:
//
//	source-<repository>.patch   combined change for one repository
//	attempt-<task>.patch        captured change for one task attempt
//	proof-<criterion>.bin       exported proof for a programmatic result
//	fixture-<criterion>.bin     the exact fixture bound by the approved check
//	media-<criterion>.<ext>     sanitized screenshot or video derivative
//	trial.md                    reviewer trial instructions
//
// Only opaque identifiers and digests cross into this contract: repository
// commits, tool digests, fixture digests, raw proof digests, session grants,
// human event digests and correction digests. Expected values, fixtures, raw
// media and private reviewer inputs stay in their approved private stores.
const (
	// OrderKindScopeV2 signs an OrderV2Scope.
	OrderKindScopeV2 = "scope_v2"
	// OrderKindCandidateV2 signs an OrderV2Candidate.
	OrderKindCandidateV2 = "candidate_v2"
	// OrderKindTrialV2 signs one OrderV2Trial receipt.
	OrderKindTrialV2 = "trial_v2"
	// OrderKindDispositionV2 signs one OrderV2Disposition.
	OrderKindDispositionV2 = "disposition_v2"
	// OrderKindCheckpointV2 signs one OrderV2Checkpoint.
	OrderKindCheckpointV2 = "checkpoint_v2"
)

// orderV2Kind reports whether the kind selects one V2 signed subject. It is
// the only bridge between the V1 orderKind predicate and the V2 contract.
func orderV2Kind(kind string) bool {
	switch kind {
	case OrderKindScopeV2, OrderKindCandidateV2, OrderKindTrialV2, OrderKindDispositionV2, OrderKindCheckpointV2:
		return true
	}
	return false
}

// The V2 qualification phase list. Build once in a builder Cube, destroy it,
// install the exact package bytes in a fresh target Cube, observe from a
// separate verifier Cube, and capture visible changes in an isolated browser.
// Scope.Phases must list these in this order; capture is required exactly when
// one check is visible.
const (
	OrderV2PhaseBuilder  = "builder"
	OrderV2PhaseTarget   = "target"
	OrderV2PhaseVerifier = "verifier"
	OrderV2PhaseCapture  = "capture"
)

// Phase outcomes. Only "pass" contributes to readiness.
const (
	OrderV2PhasePass         = "pass"
	OrderV2PhaseFail         = "fail"
	OrderV2PhaseInconclusive = "inconclusive"
)

// Check families. A manual family check carries a reviewer role and rubric; a
// visible check needs sanitized media; a programmatic check exports
// reproducible proof.
const (
	OrderV2FamilyProgrammatic = "programmatic"
	OrderV2FamilyVisible      = "visible"
	OrderV2FamilyManual       = "manual"
)

// Result statuses. MISSING and INCONCLUSIVE are valid negative evidence: they
// verify but block readiness. A result measured against an older package is
// not a status here; it is rejected because PackageDigest must match the
// candidate.
const (
	OrderV2StatusPass         = "PASS"
	OrderV2StatusFail         = "FAIL"
	OrderV2StatusMissing      = "MISSING"
	OrderV2StatusInconclusive = "INCONCLUSIVE"
	OrderV2StatusPendingHuman = "PENDING_HUMAN"
)

// Disposition outcomes. Exactly one outcome is valid for a candidate.
const (
	OrderV2OutcomeAccepted = "accepted"
	OrderV2OutcomeReturned = "returned"
	OrderV2OutcomeRejected = "rejected"
)

// Human event answers. Criterion judgments use pass or fail; the package
// decision uses one of the outcome answers and the OrderV2OutcomeSubject.
const (
	OrderV2AnswerPass   = "pass"
	OrderV2AnswerFail   = "fail"
	OrderV2AnswerAccept = "accept"
	OrderV2AnswerReturn = "return"
	OrderV2AnswerReject = "reject"

	// OrderV2OutcomeSubject is the human event subject reserved for the
	// package decision itself.
	OrderV2OutcomeSubject = "outcome"
)

// OrderV2TrialInstructionsFile is the required exported trial instruction
// document. The candidate binds its digest; the trial receipt binds the same
// digest.
const OrderV2TrialInstructionsFile = "trial.md"

// orderV2MediaExtensions is the closed set of sanitized derivative formats.
var orderV2MediaExtensions = map[string]bool{
	"png":  true,
	"jpg":  true,
	"jpeg": true,
	"webp": true,
	"mp4":  true,
}

// orderV2PhaseOrder fixes the qualification sequence.
var orderV2PhaseOrder = map[string]int{
	OrderV2PhaseBuilder:  0,
	OrderV2PhaseTarget:   1,
	OrderV2PhaseVerifier: 2,
	OrderV2PhaseCapture:  3,
}

// V2 evidence file names. The factory uses these helpers to build the manifest
// and the verifier uses them to derive the exact expected attachment set, so
// neither side can silently rename a bound artifact.
func OrderV2SourcePatchName(repository string) string { return "source-" + repository + ".patch" }
func OrderV2AttemptPatchName(task string) string      { return "attempt-" + task + ".patch" }
func OrderV2ProofName(criterion string) string        { return "proof-" + criterion + ".bin" }
func OrderV2FixtureName(criterion string) string      { return "fixture-" + criterion + ".bin" }
func OrderV2MediaName(criterion, extension string) string {
	return "media-" + criterion + "." + strings.TrimPrefix(extension, ".")
}

// OrderV2Repository is one approved pinned source base. Combined trees belong
// to the candidate because they result from the authorized task attempts.
type OrderV2Repository struct {
	Base string `json:"base"`
}

// OrderV2Task is one authorized unit of work. WritePaths is the only path
// authority for the task's captured change; ReadPaths records what the worker
// was permitted to inspect.
type OrderV2Task struct {
	ID         string            `json:"id"`
	Repository string            `json:"repository"`
	Owner      string            `json:"owner"`
	ReadPaths  []string          `json:"read_paths,omitempty"`
	WritePaths []string          `json:"write_paths"`
	Interfaces map[string]string `json:"interfaces,omitempty"` // approved name to version
	DependsOn  []string          `json:"depends_on,omitempty"`
}

// OrderV2Check is one operator-approved check family. Manual checks carry a
// reviewer role and rubric and may not be satisfied by machine evidence.
type OrderV2Check struct {
	Family        string `json:"family"`
	Expected      string `json:"expected"`
	Unit          string `json:"unit"`
	FixtureDigest string `json:"fixture_digest,omitempty"`
	ToolDigest    string `json:"tool_digest,omitempty"`
	Mandatory     bool   `json:"mandatory"`
	ManualRole    string `json:"manual_role,omitempty"`
	Rubric        string `json:"rubric,omitempty"`
}

// OrderV2Obligation binds one criterion to its approved check and to the task
// that must produce its evidence. Manual is redundant with the check reviewer
// role on purpose: a signed obligation cannot silently turn into a machine
// judgment.
type OrderV2Obligation struct {
	ID     string `json:"id"`
	Check  string `json:"check"`
	Task   string `json:"task"`
	Manual bool   `json:"manual"`
}

// OrderV2Programs pins every program allowed to produce qualification
// evidence. Observer and sanitizer are required when a visible check exists.
type OrderV2Programs struct {
	Builder   string `json:"builder"`
	Installer string `json:"installer"`
	Verifier  string `json:"verifier"`
	Observer  string `json:"observer,omitempty"`
	Sanitizer string `json:"sanitizer,omitempty"`
}

// OrderV2Limits bounds the export and the authorized attempt count. The
// budget ledger remains authoritative for spend; this is the contract bound.
type OrderV2Limits struct {
	AttachmentBytes int64 `json:"attachment_bytes"`
	AttachmentFiles int   `json:"attachment_files"`
	SpendMicros     int64 `json:"spend_micros"`
	RepairAttempts  int   `json:"repair_attempts"`
	TrialMinutes    int   `json:"trial_minutes,omitempty"`
}

// OrderV2TrialAssignment names one eligible reviewer for the candidate trial.
// Acceptance requires one complete trial receipt from each assignment.
type OrderV2TrialAssignment struct {
	ID       string `json:"id"`
	Reviewer string `json:"reviewer"`
	Role     string `json:"role"`
}

// OrderV2Scope is the authorized V2 review subject. The scope is sealed before
// implementation. It binds the order and revision generation, the policy and
// context it was frozen against, the repositories and pinned bases, the task
// path and interface grants, the approved checks and obligations, the pinned
// programs, the limits, and the required phase, file and trial set.
type OrderV2Scope struct {
	OrderID       string                       `json:"order_id"`
	Revision      uint64                       `json:"revision"`
	Generation    uint64                       `json:"generation"`
	PolicyDigest  string                       `json:"policy_digest"`
	ContextDigest string                       `json:"context_digest"`
	Repositories  map[string]OrderV2Repository `json:"repositories"`
	Tasks         []OrderV2Task                `json:"tasks"`
	Checks        map[string]OrderV2Check      `json:"checks"`
	Obligations   []OrderV2Obligation          `json:"obligations"`
	Programs      OrderV2Programs              `json:"programs"`
	Limits        OrderV2Limits                `json:"limits"`
	Phases        []string                     `json:"phases"`
	Files         []string                     `json:"files"`
	Trials        []OrderV2TrialAssignment     `json:"trial_assignments"`
	// TrialInstructionsDigest binds the exact operator-approved trial.md bytes
	// authorized with this scope revision. Candidate and trial receipts must
	// carry the same digest and the exported manifest must hash to it.
	TrialInstructionsDigest string              `json:"trial_instructions_digest"`
	Supersessions           []OrderSupersession `json:"supersessions,omitempty"`
}

// OrderV2Attempt is the captured change for one authorized task. ID equals the
// task ID for the final attempt that assembly admitted.
type OrderV2Attempt struct {
	ID          string   `json:"id"`
	Task        string   `json:"task"`
	InputTree   string   `json:"input_tree"`
	OutputTree  string   `json:"output_tree"`
	PatchDigest string   `json:"patch_digest"`
	Paths       []string `json:"paths"`
	Reused      bool     `json:"reused,omitempty"`
}

// OrderV2Reuse links an already confirmed attempt to this generation. The
// source candidate must appear in the signed return history, and the copied
// tree, patch and path grant must agree with the attempt that carries them.
type OrderV2Reuse struct {
	Task              string `json:"task"`
	Attempt           string `json:"attempt"`
	SourceCandidate   string `json:"source_candidate"`
	SourceAttempt     string `json:"source_attempt"`
	SourceTree        string `json:"source_tree"`
	SourcePatchDigest string `json:"source_patch_digest"`
	TargetTree        string `json:"target_tree"`
	TargetPatchDigest string `json:"target_patch_digest"`
}

// OrderV2CombinedTree is the assembled tree and patch for one repository.
type OrderV2CombinedTree struct {
	Base        string `json:"base"`
	Tree        string `json:"tree"`
	PatchDigest string `json:"patch_digest"`
}

// OrderV2PhaseReceipt is one sealed qualification phase. Each phase runs in a
// distinct Cube; the target receipt carries the exact package digest it
// installed from a fresh guest.
type OrderV2PhaseReceipt struct {
	Phase         string    `json:"phase"`
	CubeID        string    `json:"cube_id"`
	Challenge     string    `json:"challenge"`
	ProgramDigest string    `json:"program_digest"`
	InputDigest   string    `json:"input_digest,omitempty"`
	Outcome       string    `json:"outcome"`
	Cleanup       bool      `json:"cleanup_confirmed"`
	Fresh         bool      `json:"fresh_guest"`
	StartedAt     time.Time `json:"started_at"`
	EndedAt       time.Time `json:"ended_at"`
}

// OrderV2Result is one criterion observation. TargetCubeID, Challenge and
// PackageDigest bind it to the exact installation; FixtureDigest and ToolDigest
// bind it to the approved check; RawProofDigest binds the private raw proof.
type OrderV2Result struct {
	ID             string `json:"id"`
	Check          string `json:"check"`
	Status         string `json:"status"`
	Actual         string `json:"actual,omitempty"`
	Unit           string `json:"unit,omitempty"`
	PackageDigest  string `json:"package_digest"`
	TargetCubeID   string `json:"target_cube_id"`
	Challenge      string `json:"challenge"`
	FixtureDigest  string `json:"fixture_digest,omitempty"`
	ToolDigest     string `json:"tool_digest,omitempty"`
	RawProofDigest string `json:"raw_proof_digest,omitempty"`
	Proof          string `json:"proof,omitempty"`
	MediaRef       string `json:"media_ref,omitempty"`
}

// OrderV2MediaBinding binds one visible observation to its private raw proof
// and its exported sanitized derivative. Redactions must be nonempty and the
// derivative must differ from the raw digest; the raw digest may not appear in
// the exported manifest.
type OrderV2MediaBinding struct {
	ID              string `json:"id"`
	Result          string `json:"result"`
	TargetCubeID    string `json:"target_cube_id"`
	Challenge       string `json:"challenge"`
	PackageDigest   string `json:"package_digest"`
	Criterion       string `json:"criterion"`
	FixtureDigest   string `json:"fixture_digest"`
	RawProofDigest  string `json:"raw_proof_digest"`
	SanitizedDigest string `json:"sanitized_digest"`
	Derivative      string `json:"derivative"`
	SanitizerDigest string `json:"sanitizer_digest"`
	Redactions      int    `json:"redactions"`
}

// OrderV2Candidate is the sealed assembled package and its complete proof. It
// binds the authorized scope, the generation, every admitted attempt and reuse
// link, the combined trees, the exact package bytes, the exported manifest,
// the private proof manifest, the observations, the media bindings, the trial
// instructions and every required phase receipt.
type OrderV2Candidate struct {
	OrderID           string                         `json:"order_id"`
	Revision          uint64                         `json:"revision"`
	ScopeDigest       string                         `json:"scope_digest"`
	Generation        uint64                         `json:"generation"`
	PreviousReceipt   string                         `json:"previous_receipt,omitempty"`
	Challenge         string                         `json:"challenge"`
	Attempts          []OrderV2Attempt               `json:"attempts"`
	Reuse             []OrderV2Reuse                 `json:"reuse,omitempty"`
	Repositories      map[string]OrderV2CombinedTree `json:"repositories"`
	Phases            map[string]OrderV2PhaseReceipt `json:"phases"`
	PackageDigest     string                         `json:"package_digest"`
	Manifest          map[string]string              `json:"manifest"`
	ProofManifest     map[string]string              `json:"proof_manifest"`
	Results           []OrderV2Result                `json:"results"`
	Media             []OrderV2MediaBinding          `json:"media,omitempty"`
	Corrections       []string                       `json:"corrections,omitempty"`
	TrialInstructions string                         `json:"trial_instructions"`
}

// OrderV2TrialUsage records what a reviewer actually used inside the allowed
// input set. Trial inputs never overlap machine proof.
type OrderV2TrialUsage struct {
	Sessions int      `json:"sessions"`
	Seconds  int64    `json:"seconds"`
	Inputs   []string `json:"inputs"`
}

// OrderV2Trial is a reviewer session receipt. It binds the exact candidate,
// assignment, reviewer and session grant; records opening, access, closure and
// usage; and confirms cleanup separately from the candidate's own proof.
type OrderV2Trial struct {
	OrderID            string            `json:"order_id"`
	Revision           uint64            `json:"revision"`
	Generation         uint64            `json:"generation"`
	CandidateDigest    string            `json:"candidate_digest"`
	Assignment         string            `json:"assignment"`
	Reviewer           string            `json:"reviewer"`
	Role               string            `json:"role"`
	SessionGrant       string            `json:"session_grant_digest"`
	AccessLog          string            `json:"access_log_digest"`
	Teardown           string            `json:"teardown_digest"`
	AllowedInputs      []string          `json:"allowed_inputs"`
	InstructionsDigest string            `json:"instructions_digest"`
	OpenedAt           time.Time         `json:"opened_at"`
	ClosedAt           time.Time         `json:"closed_at"`
	Usage              OrderV2TrialUsage `json:"usage"`
	CleanupConfirmed   bool              `json:"cleanup_confirmed"`
}

// OrderV2HumanEvent is one attributable human judgment. Only the signed
// action digest and the closed answer cross; the private subject detail stays
// with the authority service.
type OrderV2HumanEvent struct {
	ID      string `json:"id"`
	Actor   string `json:"actor"`
	Role    string `json:"role"`
	Purpose string `json:"purpose"`
	Subject string `json:"subject"`
	Answer  string `json:"answer"`
	Digest  string `json:"digest"`
}

// OrderV2Correction is one retained correction. A later candidate must carry
// its ID and pass the corrected criterion unless an authorized owner retires
// it through a newer scope supersession.
type OrderV2Correction struct {
	ID           string `json:"id"`
	Criterion    string `json:"criterion"`
	Check        string `json:"check"`
	Source       string `json:"source_digest"`
	Digest       string `json:"digest"`
	SupersededBy string `json:"superseded_by,omitempty"`
}

// OrderV2Disposition is the single winning decision for one candidate. It
// binds the exact candidate, the previous receipt, the human events, the
// retained corrections and the required trial receipt references.
type OrderV2Disposition struct {
	OrderID         string              `json:"order_id"`
	Revision        uint64              `json:"revision"`
	Generation      uint64              `json:"generation"`
	CandidateDigest string              `json:"candidate_digest"`
	PreviousReceipt string              `json:"previous_receipt,omitempty"`
	Outcome         string              `json:"outcome"`
	HumanEvents     []OrderV2HumanEvent `json:"human_events"`
	Corrections     []OrderV2Correction `json:"corrections,omitempty"`
	TrialRefs       []string            `json:"trial_refs,omitempty"`
}

// OrderV2Checkpoint is the separately signed freshness anchor. Candidate and
// Disposition name the exact head; Trials and Corrections list the receipts
// and retained correction digests that head accounts for.
type OrderV2Checkpoint struct {
	OrderID     string    `json:"order_id"`
	Revision    uint64    `json:"revision"`
	Generation  uint64    `json:"generation"`
	Sequence    uint64    `json:"sequence"`
	Candidate   string    `json:"candidate_digest"`
	Disposition string    `json:"disposition_digest,omitempty"`
	Trials      []string  `json:"trial_digests,omitempty"`
	Corrections []string  `json:"correction_digests,omitempty"`
	ObservedAt  time.Time `json:"observed_at"`
}

// OrderV2Bundle is a protected offline export. Trust anchors and the external
// head are supplied by the verifier, never by the exporting party.
type OrderV2Bundle struct {
	Scope       OrderSeal         `json:"scope"`
	Candidate   OrderSeal         `json:"candidate"`
	Trials      []OrderSeal       `json:"trials,omitempty"`
	History     []OrderSeal       `json:"history,omitempty"` // returned dispositions, oldest first
	Disposition OrderSeal         `json:"disposition,omitzero"`
	Checkpoint  OrderSeal         `json:"checkpoint,omitzero"`
	Attachments map[string][]byte `json:"attachments"`
}

// OrderV2VerifyOptions carries externally trusted verification facts. AsOf is
// the trusted checkpoint time; ActiveCandidate and ActiveGeneration identify
// the current head. A bundle checkpoint is cross-checked against them.
type OrderV2VerifyOptions struct {
	PublicKeys       []ed25519.PublicKey
	Revoked          map[string]bool // key IDs, nil when no revocation list is available
	AsOf             time.Time
	ActiveCandidate  string
	ActiveGeneration uint64
}

// OrderV2Verdict separates intact historical evidence from current authority.
// Historical is set only when a trusted anchor proves a newer active
// candidate exists; Current is set only when the anchor names this candidate.
type OrderV2Verdict struct {
	Trusted      bool      `json:"trusted"`
	Integrity    bool      `json:"integrity"`
	Complete     bool      `json:"complete"`
	MachineReady bool      `json:"machine_ready"`
	Historical   bool      `json:"historical"`
	Current      bool      `json:"current"`
	Outcome      string    `json:"outcome,omitempty"`
	Freshness    string    `json:"freshness"`
	Revocation   string    `json:"revocation"`
	AsOf         time.Time `json:"as_of,omitzero"`
}

func orderV2Invalid(format string, args ...any) error {
	return fmt.Errorf("%w: V2 "+format, append([]any{ErrInvalidBundle}, args...)...)
}

// ErrV2Freshness reports that intact V2 evidence has no usable freshness
// anchor: the checkpoint observation is outside the trusted time, the
// checkpoint and external head disagree, or a decision needs a current or
// newer checkpoint. A broken checkpoint seal, unknown key or malformed
// checkpoint structure is a refusal and never carries this sentinel.
var ErrV2Freshness = errors.New("evidence: V2 order freshness anchor is not current")

func orderV2Freshness(format string, args ...any) error {
	return fmt.Errorf("%w: %w: V2 "+format, append([]any{ErrV2Freshness, ErrInvalidBundle}, args...)...)
}

func orderV2Digest(field, value string) error {
	if !digestPattern.MatchString(value) {
		return orderV2Invalid("%s digest is missing or malformed", field)
	}
	return nil
}

func orderV2Path(field, value string) error {
	if value == "" || !fs.ValidPath(value) || value == "." {
		return orderV2Invalid("%s %q is not a clean relative path", field, value)
	}
	return nil
}

func orderV2Within(roots []string, target string) bool {
	return slices.ContainsFunc(roots, func(root string) bool {
		return target == root || strings.HasPrefix(target, root+"/")
	})
}

func orderV2SameSet(left, right []string) bool {
	a, b := slices.Clone(left), slices.Clone(right)
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(a, b)
}

func orderV2Assignment(scope OrderV2Scope, id string) (OrderV2TrialAssignment, bool) {
	for _, assignment := range scope.Trials {
		if assignment.ID == id {
			return assignment, true
		}
	}
	return OrderV2TrialAssignment{}, false
}

func orderV2Obligation(scope OrderV2Scope, id string) (OrderV2Obligation, bool) {
	for _, obligation := range scope.Obligations {
		if obligation.ID == id {
			return obligation, true
		}
	}
	return OrderV2Obligation{}, false
}

func orderV2ManualObligations(scope OrderV2Scope) map[string]bool {
	manual := map[string]bool{}
	for _, obligation := range scope.Obligations {
		if obligation.Manual {
			manual[obligation.ID] = true
		}
	}
	return manual
}

// validate checks the authorized scope in isolation. Every later binding is
// derived from these signed fields, never from worker-supplied summaries.
func (s OrderV2Scope) validate() error {
	if validateToken("order", s.OrderID) != nil || s.Revision == 0 || s.Generation == 0 {
		return orderV2Invalid("incomplete scope identity")
	}
	if orderV2Digest("policy", s.PolicyDigest) != nil || orderV2Digest("context", s.ContextDigest) != nil {
		return orderV2Invalid("scope policy or context digest is invalid")
	}
	if orderV2Digest("trial instructions digest", s.TrialInstructionsDigest) != nil {
		return orderV2Invalid("scope does not authorize trial instructions")
	}
	if len(s.Repositories) == 0 || len(s.Tasks) == 0 || len(s.Checks) == 0 || len(s.Obligations) == 0 {
		return orderV2Invalid("scope is missing repositories, tasks, checks or obligations")
	}
	repositories := map[string]bool{}
	for id, repository := range s.Repositories {
		if validateName("repository", id) != nil || !commitPattern.MatchString(repository.Base) {
			return orderV2Invalid("invalid approved repository %q", id)
		}
		repositories[id] = true
	}
	tasks := map[string]OrderV2Task{}
	for _, task := range s.Tasks {
		if validateName("task", task.ID) != nil || tasks[task.ID].ID != "" || !repositories[task.Repository] {
			return orderV2Invalid("invalid or repeated task %q", task.ID)
		}
		if validateToken("task owner", task.Owner) != nil || len(task.WritePaths) == 0 {
			return orderV2Invalid("task %q has no owner or write grant", task.ID)
		}
		for _, root := range append(slices.Clone(task.ReadPaths), task.WritePaths...) {
			if orderV2Path("task path", root) != nil {
				return orderV2Invalid("task %q has an invalid path grant", task.ID)
			}
		}
		for name, version := range task.Interfaces {
			if validateName("interface", name) != nil || validateToken("interface version", version) != nil {
				return orderV2Invalid("task %q has an invalid interface version", task.ID)
			}
		}
		tasks[task.ID] = task
	}
	for _, task := range s.Tasks {
		for _, dependency := range task.DependsOn {
			if dependency == task.ID || tasks[dependency].ID == "" {
				return orderV2Invalid("task %q has an unknown dependency", task.ID)
			}
		}
	}
	visible, mandatoryAutomation := false, false
	usedChecks := map[string]bool{}
	for name, check := range s.Checks {
		if validateName("check", name) != nil {
			return orderV2Invalid("invalid check name %q", name)
		}
		if validateText("check expected", check.Expected, MaxTextFieldBytes, true) != nil ||
			validateText("check unit", check.Unit, MaxTextFieldBytes, true) != nil {
			return orderV2Invalid("check %q has no expected value or unit", name)
		}
		switch check.Family {
		case OrderV2FamilyManual:
			if check.ManualRole == "" || validateToken("manual role", check.ManualRole) != nil ||
				validateText("manual rubric", check.Rubric, MaxTextFieldBytes, true) != nil ||
				check.FixtureDigest != "" || check.ToolDigest != "" {
				return orderV2Invalid("manual check %q is not a bounded reviewer rubric", name)
			}
		case OrderV2FamilyProgrammatic, OrderV2FamilyVisible:
			if check.ManualRole != "" {
				return orderV2Invalid("machine check %q carries a reviewer role", name)
			}
			if orderV2Digest("check fixture", check.FixtureDigest) != nil || orderV2Digest("check tool", check.ToolDigest) != nil {
				return orderV2Invalid("machine check %q is missing its approved fixture or tool", name)
			}
			if check.Family == OrderV2FamilyVisible {
				visible = true
			}
		default:
			return orderV2Invalid("check %q has an unknown family", name)
		}
		if check.Mandatory && check.Family != OrderV2FamilyManual {
			mandatoryAutomation = true
		}
	}
	if !mandatoryAutomation {
		return orderV2Invalid("scope has no mandatory automated check")
	}
	obligations := map[string]OrderV2Obligation{}
	for _, obligation := range s.Obligations {
		check, ok := s.Checks[obligation.Check]
		if validateName("criterion", obligation.ID) != nil || obligations[obligation.ID].ID != "" || !ok || tasks[obligation.Task].ID == "" ||
			obligation.Manual != (check.Family == OrderV2FamilyManual) {
			return orderV2Invalid("invalid or repeated obligation %q", obligation.ID)
		}
		usedChecks[obligation.Check] = true
		obligations[obligation.ID] = obligation
	}
	for name, check := range s.Checks {
		if check.Mandatory && !usedChecks[name] {
			return orderV2Invalid("mandatory check %q is not bound to any criterion", name)
		}
	}
	if orderV2Digest("builder program", s.Programs.Builder) != nil || orderV2Digest("installer program", s.Programs.Installer) != nil ||
		orderV2Digest("verifier program", s.Programs.Verifier) != nil {
		return orderV2Invalid("scope is missing a pinned builder, installer or verifier")
	}
	if visible {
		if orderV2Digest("observer program", s.Programs.Observer) != nil || orderV2Digest("sanitizer program", s.Programs.Sanitizer) != nil {
			return orderV2Invalid("visible checks require pinned observer and sanitizer programs")
		}
	}
	if s.Limits.AttachmentBytes <= 0 || s.Limits.AttachmentFiles <= 0 || s.Limits.SpendMicros <= 0 || s.Limits.RepairAttempts < 0 || s.Limits.TrialMinutes < 0 {
		return orderV2Invalid("scope limits are not bounded")
	}
	seenPhases := map[string]bool{}
	previousPhase := -1
	for _, phase := range s.Phases {
		index, ok := orderV2PhaseOrder[phase]
		if !ok || seenPhases[phase] || index <= previousPhase {
			return orderV2Invalid("invalid or out-of-order phase %q", phase)
		}
		seenPhases[phase] = true
		previousPhase = index
	}
	for _, required := range []string{OrderV2PhaseBuilder, OrderV2PhaseTarget, OrderV2PhaseVerifier} {
		if !seenPhases[required] {
			return orderV2Invalid("scope does not require the %s phase", required)
		}
	}
	if visible != seenPhases[OrderV2PhaseCapture] {
		return orderV2Invalid("capture phase must be required exactly when a visible check exists")
	}
	requiredFiles := map[string]bool{}
	for _, name := range s.Files {
		if validateAttachmentPath(name) != nil || requiredFiles[name] {
			return orderV2Invalid("invalid or repeated required file %q", name)
		}
		requiredFiles[name] = true
	}
	for _, required := range []string{"package.bin", OrderV2TrialInstructionsFile} {
		if !requiredFiles[required] {
			return orderV2Invalid("scope does not require %s", required)
		}
	}
	assignments := map[string]bool{}
	for _, assignment := range s.Trials {
		if validateName("trial assignment", assignment.ID) != nil || assignments[assignment.ID] ||
			validateToken("trial reviewer", assignment.Reviewer) != nil || validateToken("trial role", assignment.Role) != nil {
			return orderV2Invalid("invalid or repeated trial assignment %q", assignment.ID)
		}
		assignments[assignment.ID] = true
	}
	if len(s.Trials) == 0 {
		return orderV2Invalid("scope assigns no trial reviewer")
	}
	for _, supersession := range s.Supersessions {
		if validateName("supersession", supersession.ID) != nil || strings.TrimSpace(supersession.Authority) == "" ||
			strings.TrimSpace(supersession.Reason) == "" {
			return orderV2Invalid("invalid scope supersession")
		}
	}
	return nil
}

// ValidateOrderV2Scope checks the structural scope contract. The coordinator
// uses it after building a scope and before sealing it.
func ValidateOrderV2Scope(scope OrderV2Scope) error { return scope.validate() }

// validate checks one trial receipt against the sealed candidate and its
// assignment. A receipt never contributes to machine readiness.
func (t OrderV2Trial) validate(scope OrderV2Scope, candidate OrderV2Candidate, candidateSeal, seal OrderSeal) error {
	assignment, ok := orderV2Assignment(scope, t.Assignment)
	if !ok || t.Reviewer != assignment.Reviewer || t.Role != assignment.Role {
		return orderV2Invalid("trial does not match an approved assignment")
	}
	if t.OrderID != scope.OrderID || t.Revision != scope.Revision || t.Generation != candidate.Generation ||
		t.CandidateDigest != candidateSeal.Digest {
		return orderV2Invalid("trial does not bind the reviewed candidate")
	}
	if t.InstructionsDigest != candidate.TrialInstructions {
		return orderV2Invalid("trial instructions differ from the sealed candidate")
	}
	if orderV2Digest("trial session grant", t.SessionGrant) != nil || orderV2Digest("trial access record", t.AccessLog) != nil ||
		orderV2Digest("trial teardown", t.Teardown) != nil {
		return orderV2Invalid("trial receipt is missing session, access or teardown binding")
	}
	if len(t.AllowedInputs) == 0 {
		return orderV2Invalid("trial receipt has no allowed input set")
	}
	allowed := map[string]bool{}
	for _, input := range t.AllowedInputs {
		if orderV2Digest("trial input", input) != nil || allowed[input] {
			return orderV2Invalid("trial receipt has an invalid or repeated allowed input")
		}
		allowed[input] = true
	}
	if len(t.Usage.Inputs) == 0 || t.Usage.Sessions <= 0 || t.Usage.Seconds <= 0 {
		return orderV2Invalid("trial receipt has no recorded usage")
	}
	for _, input := range t.Usage.Inputs {
		if !allowed[input] {
			return orderV2Invalid("trial used an input outside its allowed set")
		}
	}
	if t.OpenedAt.IsZero() || t.ClosedAt.IsZero() || !t.ClosedAt.After(t.OpenedAt) {
		return orderV2Invalid("trial receipt has invalid session times")
	}
	if int64(t.ClosedAt.Sub(t.OpenedAt)/time.Second) < t.Usage.Seconds {
		return orderV2Invalid("trial usage exceeds the recorded session window")
	}
	if seal.SignedAt.Before(t.ClosedAt) || seal.SignedAt.Before(candidateSeal.SignedAt) {
		return orderV2Invalid("trial receipt predates the candidate or its own access")
	}
	// Trial input remains separate from the candidate's machine proof.
	sensitive := map[string]bool{}
	for _, digest := range candidate.Manifest {
		sensitive[digest] = true
	}
	for _, digest := range candidate.ProofManifest {
		sensitive[digest] = true
	}
	for _, input := range append(slices.Clone(t.AllowedInputs), t.Usage.Inputs...) {
		if sensitive[input] {
			return orderV2Invalid("trial input overlaps machine evidence")
		}
	}
	return nil
}

// validate checks one human event list structurally. Outcome-specific
// completeness is enforced by the disposition.
func validateOrderV2HumanEvents(scope OrderV2Scope, events []OrderV2HumanEvent) error {
	if len(events) == 0 {
		return orderV2Invalid("disposition carries no human events")
	}
	manual := orderV2ManualObligations(scope)
	seen := map[string]bool{}
	for _, event := range events {
		if validateName("human event", event.ID) != nil || seen[event.ID] ||
			validateToken("human event actor", event.Actor) != nil || validateToken("human event role", event.Role) != nil ||
			validateToken("human event purpose", event.Purpose) != nil || orderV2Digest("human event", event.Digest) != nil {
			return orderV2Invalid("invalid or repeated human event")
		}
		seen[event.ID] = true
		switch event.Answer {
		case OrderV2AnswerPass, OrderV2AnswerFail:
			if !manual[event.Subject] {
				return orderV2Invalid("human judgment targets an unknown or machine criterion")
			}
		case OrderV2AnswerAccept, OrderV2AnswerReturn, OrderV2AnswerReject:
			if event.Subject != OrderV2OutcomeSubject {
				return orderV2Invalid("package decision is not bound to the outcome subject")
			}
		default:
			return orderV2Invalid("human event has an unknown answer")
		}
	}
	if _, decisions := orderV2Decision(events); decisions > 1 {
		return orderV2Invalid("disposition carries more than one package decision")
	}
	return nil
}

// orderV2Decision returns the package decision answer and how many events
// carry one. A disposition must carry exactly one, matching its outcome.
func orderV2Decision(events []OrderV2HumanEvent) (string, int) {
	answer, count := "", 0
	for _, event := range events {
		switch event.Answer {
		case OrderV2AnswerAccept, OrderV2AnswerReturn, OrderV2AnswerReject:
			answer, count = event.Answer, count+1
		}
	}
	return answer, count
}

// validate checks one correction's opaque bindings. The criterion lookup is
// separate because a superseded correction may no longer exist in the scope.
func (c OrderV2Correction) validate() error {
	if validateName("correction", c.ID) != nil || orderV2Digest("correction source", c.Source) != nil ||
		orderV2Digest("correction", c.Digest) != nil || c.SupersededBy != "" {
		return orderV2Invalid("invalid correction record")
	}
	return nil
}

// orderV2History is the derived correction state of the return chain.
type orderV2History struct {
	active      []OrderV2Correction
	known       map[string]bool
	all         []OrderV2Correction
	corrections []string
	candidates  map[string]bool
	revisions   map[string]uint64
}

// validateOrderV2History authenticates the return chain, derives the active
// corrections from it and applies scope supersessions. It also refuses any
// second disposition for the candidate under review.
func validateOrderV2History(scope OrderV2Scope, seals []OrderSeal, rows []OrderV2Disposition, candidate OrderV2Candidate, candidateSeal OrderSeal) (orderV2History, error) {
	state := orderV2History{known: map[string]bool{}, candidates: map[string]bool{}, revisions: map[string]uint64{}}
	var previous string
	var lastGeneration, lastRevision uint64
	for index := range rows {
		row, seal := rows[index], seals[index]
		if row.OrderID != scope.OrderID || row.Revision == 0 || row.Revision < lastRevision || row.Revision > scope.Revision ||
			row.Generation <= lastGeneration || !digestPattern.MatchString(row.CandidateDigest) ||
			row.Outcome != OrderV2OutcomeReturned || row.PreviousReceipt != previous {
			return state, orderV2Invalid("invalid V2 return history")
		}
		if row.CandidateDigest == candidateSeal.Digest || state.candidates[row.CandidateDigest] {
			return state, orderV2Invalid("second disposition for the reviewed candidate")
		}
		if seal.SignedAt.After(candidateSeal.SignedAt) {
			return state, orderV2Invalid("return receipt postdates its replacement candidate")
		}
		if err := validateOrderV2HumanEvents(scope, row.HumanEvents); err != nil {
			return state, err
		}
		answer, decisions := orderV2Decision(row.HumanEvents)
		if answer != OrderV2AnswerReturn || decisions != 1 || len(row.Corrections) == 0 {
			return state, orderV2Invalid("return receipt is missing its decision or correction")
		}
		for _, correction := range row.Corrections {
			if err := correction.validate(); err != nil {
				return state, err
			}
			if state.known[correction.ID] {
				return state, orderV2Invalid("repeated correction across returns")
			}
			state.known[correction.ID] = true
			state.revisions[correction.ID] = row.Revision
			state.all = append(state.all, correction)
			state.corrections = append(state.corrections, correction.Digest)
		}
		state.candidates[row.CandidateDigest] = true
		previous = seal.Digest
		lastGeneration, lastRevision = row.Generation, row.Revision
	}
	if len(rows) > 0 {
		if candidate.PreviousReceipt != previous {
			return state, orderV2Invalid("candidate does not continue the return chain")
		}
		if candidate.Generation <= lastGeneration {
			return state, orderV2Invalid("candidate generation does not follow the return history")
		}
	} else if candidate.PreviousReceipt != "" {
		return state, orderV2Invalid("candidate claims a previous receipt with no history")
	}
	if candidate.Generation < scope.Generation {
		return state, orderV2Invalid("candidate generation predates the authorized scope")
	}
	retired := map[string]bool{}
	for _, supersession := range scope.Supersessions {
		retiredCorrection := false
		for index := range state.all {
			if state.all[index].ID != supersession.ID {
				continue
			}
			retiredCorrection = true
			if state.revisions[supersession.ID] >= scope.Revision {
				return state, orderV2Invalid("correction supersession requires a newer scope revision")
			}
		}
		if !retiredCorrection || retired[supersession.ID] {
			return state, orderV2Invalid("supersession names no active return correction")
		}
		retired[supersession.ID] = true
	}
	for index := range state.all {
		correction := state.all[index]
		if retired[correction.ID] {
			continue
		}
		obligation, ok := orderV2Obligation(scope, correction.Criterion)
		if !ok || correction.Check != obligation.Check {
			return state, orderV2Invalid("retained correction names no authorized criterion")
		}
		state.active = append(state.active, correction)
	}
	return state, nil
}

// VerifyOrderV2 authenticates a protected V2 export and re-derives every
// binding from the signed scope. A nil error records intact evidence; it is not
// by itself a current acceptance. Acceptance also requires complete passing
// machine evidence, every assigned human judgment, every required trial
// receipt and a trusted checkpoint that names this candidate.
func VerifyOrderV2(b OrderV2Bundle, opts OrderV2VerifyOptions) (OrderV2Verdict, error) {
	v := OrderV2Verdict{Freshness: "unknown", Revocation: "unknown", AsOf: opts.AsOf}
	anchored := !opts.AsOf.IsZero()
	verify := func(seal OrderSeal, kind string, out any) error {
		if err := VerifyOrderSeal(seal, kind, opts.PublicKeys, out); err != nil {
			return fmt.Errorf("order v2 %s: %w", kind, err)
		}
		if opts.Revoked[seal.KeyID] {
			v.Revocation = "revoked"
			return fmt.Errorf("%w: revoked V2 %s signer", ErrInvalidSignature, kind)
		}
		if !opts.AsOf.IsZero() && seal.SignedAt.After(opts.AsOf) {
			anchored = false
		}
		return nil
	}

	var scope OrderV2Scope
	if err := verify(b.Scope, OrderKindScopeV2, &scope); err != nil {
		return v, err
	}
	if err := scope.validate(); err != nil {
		return v, err
	}
	var candidate OrderV2Candidate
	if err := verify(b.Candidate, OrderKindCandidateV2, &candidate); err != nil {
		return v, err
	}
	history := make([]OrderV2Disposition, len(b.History))
	for index := range b.History {
		if err := verify(b.History[index], OrderKindDispositionV2, &history[index]); err != nil {
			return v, err
		}
	}
	var disposition OrderV2Disposition
	var dispositionSeal OrderSeal
	if !b.Disposition.IsZero() {
		if err := verify(b.Disposition, OrderKindDispositionV2, &disposition); err != nil {
			return v, err
		}
		dispositionSeal = b.Disposition
	}
	trials := make([]OrderV2Trial, len(b.Trials))
	for index := range b.Trials {
		if err := verify(b.Trials[index], OrderKindTrialV2, &trials[index]); err != nil {
			return v, err
		}
	}
	var checkpoint OrderV2Checkpoint
	haveCheckpoint := !b.Checkpoint.IsZero()
	if haveCheckpoint {
		if err := verify(b.Checkpoint, OrderKindCheckpointV2, &checkpoint); err != nil {
			return v, err
		}
	}

	v.Trusted = true
	if anchored && opts.Revoked != nil {
		v.Revocation = "not_revoked"
	}
	historyState, err := validateOrderV2History(scope, b.History, history, candidate, b.Candidate)
	if err != nil {
		return v, err
	}
	complete, ready, err := candidate.verify(scope, b.Scope, b.Candidate, b.Attachments, historyState)
	if err != nil {
		return v, err
	}
	v.Integrity, v.Complete, v.MachineReady = true, complete, ready
	for index := range trials {
		if err := trials[index].validate(scope, candidate, b.Candidate, b.Trials[index]); err != nil {
			return v, err
		}
	}
	if !dispositionSeal.IsZero() {
		if err := disposition.validate(scope, candidate, b.Candidate, dispositionSeal, trials, b.Trials, complete, ready); err != nil {
			return v, err
		}
		v.Outcome = disposition.Outcome
	}

	headCandidate, headGeneration := opts.ActiveCandidate, opts.ActiveGeneration
	if haveCheckpoint {
		if err := checkpoint.validateStructure(scope); err != nil {
			return v, err
		}
		if anchored {
			if checkpoint.ObservedAt.After(opts.AsOf) {
				return v, orderV2Freshness("checkpoint observation postdates trusted time")
			}
			if headCandidate != "" && checkpoint.Candidate != "" && headCandidate != checkpoint.Candidate {
				return v, orderV2Freshness("signed checkpoint and external head disagree")
			}
			if headCandidate == "" {
				headCandidate = checkpoint.Candidate
			}
			if headGeneration == 0 {
				headGeneration = checkpoint.Generation
			}
			if err := checkpoint.matchBundle(scope, b.Checkpoint, b.Candidate, b.Disposition, disposition, b.Trials, historyState, candidate.Generation); err != nil {
				return v, err
			}
		}
	}
	if anchored && headCandidate != "" {
		switch {
		case headCandidate == b.Candidate.Digest:
			v.Freshness, v.Current = "current", true
			if headGeneration != 0 && headGeneration != candidate.Generation {
				return v, orderV2Freshness("current head generation differs from the candidate")
			}
		case headGeneration > candidate.Generation:
			v.Freshness, v.Historical = "historical", true
		default:
			return v, orderV2Freshness("checkpoint does not anchor this candidate")
		}
	}
	if !dispositionSeal.IsZero() && v.Freshness == "unknown" {
		return v, orderV2Freshness("decision requires a trusted current or newer checkpoint")
	}
	return v, nil
}

// validateStructure checks the checkpoint's own identity before it is used as
// a freshness anchor.
func (cp OrderV2Checkpoint) validateStructure(scope OrderV2Scope) error {
	if cp.OrderID != scope.OrderID || cp.Sequence == 0 || cp.Generation == 0 || cp.Candidate == "" ||
		orderV2Digest("checkpoint candidate", cp.Candidate) != nil || cp.ObservedAt.IsZero() {
		return orderV2Invalid("invalid V2 checkpoint")
	}
	for _, digest := range cp.Corrections {
		if orderV2Digest("checkpoint correction", digest) != nil {
			return orderV2Invalid("checkpoint correction list is malformed")
		}
	}
	for _, digest := range cp.Trials {
		if orderV2Digest("checkpoint trial", digest) != nil {
			return orderV2Invalid("checkpoint trial list is malformed")
		}
	}
	return nil
}

// matchBundle cross-checks a usable checkpoint against the bundle head. When
// the checkpoint names a newer candidate it is a historical anchor; otherwise
// it must name exactly this candidate, disposition and trial set.
func (cp OrderV2Checkpoint) matchBundle(scope OrderV2Scope, cpSeal, candidateSeal, dispositionSeal OrderSeal, disposition OrderV2Disposition, trialSeals []OrderSeal, history orderV2History, generation uint64) error {
	if cp.ObservedAt.After(cpSeal.SignedAt) || cpSeal.SignedAt.Before(candidateSeal.SignedAt) {
		return orderV2Invalid("checkpoint time is not ordered")
	}
	if cp.Candidate != candidateSeal.Digest {
		if cp.Generation <= generation {
			return orderV2Freshness("checkpoint does not anchor this candidate")
		}
		return nil
	}
	if cp.Revision != scope.Revision || cp.Generation != generation {
		return orderV2Freshness("checkpoint identity differs from the candidate")
	}
	if dispositionSeal.IsZero() {
		if cp.Disposition != "" {
			return orderV2Invalid("checkpoint names a disposition the export omits")
		}
		known := map[string]bool{}
		for _, seal := range trialSeals {
			known[seal.Digest] = true
		}
		for _, digest := range cp.Trials {
			if !known[digest] {
				return orderV2Invalid("checkpoint names a trial the export omits")
			}
		}
		if !slices.Equal(cp.Corrections, history.corrections) {
			return orderV2Invalid("checkpoint correction history differs from the returns")
		}
		return nil
	}
	if cp.Disposition != dispositionSeal.Digest {
		return orderV2Invalid("checkpoint names a different disposition")
	}
	if cpSeal.SignedAt.Before(dispositionSeal.SignedAt) {
		return orderV2Invalid("checkpoint predates its disposition")
	}
	if !orderV2SameSet(cp.Trials, disposition.TrialRefs) {
		return orderV2Invalid("checkpoint and disposition trial receipts differ")
	}
	want := append(slices.Clone(history.corrections), orderV2CorrectionDigests(disposition.Corrections)...)
	if !slices.Equal(cp.Corrections, want) {
		return orderV2Invalid("checkpoint correction history differs from the dispositions")
	}
	return nil
}

func orderV2CorrectionDigests(corrections []OrderV2Correction) []string {
	digests := make([]string, 0, len(corrections))
	for _, correction := range corrections {
		digests = append(digests, correction.Digest)
	}
	return digests
}

// validate enforces one outcome and its own evidence: acceptance needs
// complete passing machine evidence, every human judgment and every required
// trial receipt; a return needs a concrete correction; a rejection closes
// without one.
func (d OrderV2Disposition) validate(scope OrderV2Scope, candidate OrderV2Candidate, candidateSeal, seal OrderSeal, trials []OrderV2Trial, trialSeals []OrderSeal, complete, ready bool) error {
	if d.OrderID != scope.OrderID || d.Revision != scope.Revision || d.Generation != candidate.Generation ||
		d.CandidateDigest != candidateSeal.Digest || d.PreviousReceipt != candidate.PreviousReceipt {
		return orderV2Invalid("disposition does not identify the reviewed candidate")
	}
	if seal.SignedAt.Before(candidateSeal.SignedAt) {
		return orderV2Invalid("disposition predates the candidate")
	}
	if err := validateOrderV2HumanEvents(scope, d.HumanEvents); err != nil {
		return err
	}
	for _, correction := range d.Corrections {
		if err := correction.validate(); err != nil {
			return err
		}
		obligation, ok := orderV2Obligation(scope, correction.Criterion)
		if !ok || correction.Check != obligation.Check {
			return orderV2Invalid("new correction names no authorized criterion")
		}
	}
	trialByDigest := map[string]int{}
	for index := range trialSeals {
		trialByDigest[trialSeals[index].Digest] = index
	}
	referenced := map[string]bool{}
	for _, ref := range d.TrialRefs {
		index, ok := trialByDigest[ref]
		if !ok || referenced[ref] {
			return orderV2Invalid("missing or repeated trial reference")
		}
		if trials[index].CandidateDigest != candidateSeal.Digest {
			return orderV2Invalid("trial reference names another candidate")
		}
		if trialSeals[index].SignedAt.After(seal.SignedAt) {
			return orderV2Invalid("trial receipt postdates the disposition")
		}
		referenced[ref] = true
	}
	decision, decisions := orderV2Decision(d.HumanEvents)
	if decisions != 1 {
		return orderV2Invalid("disposition must carry exactly one package decision")
	}
	switch d.Outcome {
	case OrderV2OutcomeAccepted:
		if len(d.Corrections) != 0 || !complete || !ready {
			return orderV2Invalid("acceptance requires complete passing evidence and no new correction")
		}
		if decision != OrderV2AnswerAccept {
			return orderV2Invalid("acceptance has no single accept decision")
		}
		manual := orderV2ManualObligations(scope)
		judged := map[string]bool{}
		for _, event := range d.HumanEvents {
			switch event.Answer {
			case OrderV2AnswerPass:
				if judged[event.Subject] {
					return orderV2Invalid("repeated human judgment")
				}
				judged[event.Subject] = true
			case OrderV2AnswerFail:
				return orderV2Invalid("accepted decision carries a negative judgment")
			}
		}
		if len(judged) != len(manual) {
			return orderV2Invalid("acceptance is missing a human judgment")
		}
		for index := range trialSeals {
			if trials[index].CandidateDigest != candidateSeal.Digest {
				continue
			}
			if !referenced[trialSeals[index].Digest] {
				return orderV2Invalid("acceptance omits an available trial receipt")
			}
		}
		for _, assignment := range scope.Trials {
			found := 0
			for ref := range referenced {
				trial := trials[trialByDigest[ref]]
				if trial.Assignment != assignment.ID {
					continue
				}
				if trial.Reviewer != assignment.Reviewer || trial.Role != assignment.Role || !trial.CleanupConfirmed {
					return orderV2Invalid("trial receipt does not satisfy its assignment")
				}
				found++
			}
			if found != 1 {
				return orderV2Invalid("acceptance is missing the required trial for %q", assignment.ID)
			}
		}
		for ref := range referenced {
			if _, ok := orderV2Assignment(scope, trials[trialByDigest[ref]].Assignment); !ok {
				return orderV2Invalid("trial reference names an unassigned reviewer")
			}
		}
	case OrderV2OutcomeReturned:
		if len(d.Corrections) == 0 {
			return orderV2Invalid("return requires a concrete correction")
		}
		if decision != OrderV2AnswerReturn {
			return orderV2Invalid("return decision has no human return event")
		}
	case OrderV2OutcomeRejected:
		if len(d.Corrections) != 0 {
			return orderV2Invalid("rejection carries replacement conditions")
		}
		if decision != OrderV2AnswerReject {
			return orderV2Invalid("rejection has no human reject event")
		}
	default:
		return orderV2Invalid("unknown disposition outcome")
	}
	return nil
}

// verify re-derives the candidate's attachment set, observations, media and
// phase receipts from the signed scope. It returns evidence completeness and
// machine readiness separately: negative evidence verifies but is never ready.
func (c OrderV2Candidate) verify(scope OrderV2Scope, scopeSeal, candidateSeal OrderSeal, files map[string][]byte, history orderV2History) (bool, bool, error) {
	if c.OrderID != scope.OrderID || c.Revision != scope.Revision || c.ScopeDigest != scopeSeal.Digest ||
		c.Generation < scope.Generation || validateToken("candidate challenge", c.Challenge) != nil {
		return false, false, orderV2Invalid("candidate identity does not match its scope")
	}
	if orderV2Digest("candidate package", c.PackageDigest) != nil || orderV2Digest("trial instructions", c.TrialInstructions) != nil {
		return false, false, orderV2Invalid("candidate is missing its package or trial instructions digest")
	}
	if c.TrialInstructions != scope.TrialInstructionsDigest {
		return false, false, orderV2Invalid("candidate trial instructions differ from the authorized scope")
	}
	if files == nil {
		files = map[string][]byte{}
	}
	tasks := map[string]OrderV2Task{}
	for _, task := range scope.Tasks {
		tasks[task.ID] = task
	}
	attempts := map[string]OrderV2Attempt{}
	for _, attempt := range c.Attempts {
		task, ok := tasks[attempt.Task]
		if !ok || attempt.ID != attempt.Task || attempts[attempt.Task].ID != "" {
			return false, false, orderV2Invalid("invalid or repeated attempt %q", attempt.ID)
		}
		if len(attempt.Paths) == 0 || !commitPattern.MatchString(attempt.InputTree) ||
			!commitPattern.MatchString(attempt.OutputTree) || attempt.InputTree == attempt.OutputTree ||
			orderV2Digest("attempt patch", attempt.PatchDigest) != nil {
			return false, false, orderV2Invalid("attempt %q is not a bounded captured change", attempt.ID)
		}
		for _, changed := range attempt.Paths {
			if orderV2Path("attempt path", changed) != nil || !orderV2Within(task.WritePaths, changed) {
				return false, false, orderV2Invalid("attempt %q changed a path outside its grant", attempt.ID)
			}
		}
		attempts[attempt.Task] = attempt
	}
	if len(attempts) != len(scope.Tasks) {
		return false, false, orderV2Invalid("candidate omits an authorized task attempt")
	}
	reused := map[string]OrderV2Reuse{}
	for _, reuse := range c.Reuse {
		attempt, ok := attempts[reuse.Task]
		if !ok || reuse.Attempt != reuse.Task || reused[reuse.Task].Task != "" {
			return false, false, orderV2Invalid("invalid or repeated reuse link")
		}
		if orderV2Digest("reuse source candidate", reuse.SourceCandidate) != nil ||
			validateName("reuse source attempt", reuse.SourceAttempt) != nil ||
			reuse.SourceAttempt != reuse.Task || !history.candidates[reuse.SourceCandidate] {
			return false, false, orderV2Invalid("reuse link does not name a confirmed attempt")
		}
		if reuse.SourceTree != attempt.InputTree || reuse.TargetTree != attempt.OutputTree ||
			reuse.SourcePatchDigest != attempt.PatchDigest || reuse.TargetPatchDigest != attempt.PatchDigest {
			return false, false, orderV2Invalid("reuse link differs from the copied attempt")
		}
		reused[reuse.Task] = reuse
	}
	for _, task := range scope.Tasks {
		if attempts[task.ID].Reused != (reused[task.ID].Task != "") {
			return false, false, orderV2Invalid("attempt reuse flag differs from its reuse link")
		}
	}
	if len(c.Reuse) > 0 && c.PreviousReceipt == "" {
		return false, false, orderV2Invalid("reuse requires a replacement generation")
	}

	// Combined trees must reproduce the approved bases and their source patch.
	repoTasks := map[string][]string{}
	for _, task := range scope.Tasks {
		repoTasks[task.Repository] = append(repoTasks[task.Repository], task.ID)
	}
	if len(c.Repositories) != len(repoTasks) {
		return false, false, orderV2Invalid("candidate omits or adds a repository tree")
	}
	for repository, taskIDs := range repoTasks {
		combined, ok := c.Repositories[repository]
		approved := scope.Repositories[repository]
		if !ok || combined.Base != approved.Base || !commitPattern.MatchString(combined.Tree) ||
			combined.Tree == combined.Base || orderV2Digest("combined patch", combined.PatchDigest) != nil {
			return false, false, orderV2Invalid("repository %q has no bound combined tree", repository)
		}
		patch := files[OrderV2SourcePatchName(repository)]
		if c.Manifest[OrderV2SourcePatchName(repository)] != combined.PatchDigest ||
			digestOfBytes(patch) != combined.PatchDigest || !bytes.HasPrefix(patch, []byte("diff --git ")) {
			return false, false, orderV2Invalid("repository %q source patch is missing or substituted", repository)
		}
		if len(taskIDs) == 1 {
			attempt := attempts[taskIDs[0]]
			if attempt.OutputTree != combined.Tree || attempt.PatchDigest != combined.PatchDigest {
				return false, false, orderV2Invalid("repository %q assembly differs from its captured change", repository)
			}
		}
	}

	// Every required phase is reserved, ordered, distinct and cleaned.
	complete, ready := true, true
	if len(c.Phases) != len(scope.Phases) {
		return false, false, orderV2Invalid("candidate does not reserve exactly the required phases")
	}
	phaseProgram := map[string]string{
		OrderV2PhaseBuilder:  scope.Programs.Builder,
		OrderV2PhaseTarget:   scope.Programs.Installer,
		OrderV2PhaseVerifier: scope.Programs.Verifier,
		OrderV2PhaseCapture:  scope.Programs.Observer,
	}
	cubes := map[string]bool{}
	var previousEnd time.Time
	for _, phase := range scope.Phases {
		receipt, ok := c.Phases[phase]
		if !ok || receipt.Phase != phase || receipt.CubeID == "" || cubes[receipt.CubeID] {
			return false, false, orderV2Invalid("phase %q has no distinct receipt", phase)
		}
		cubes[receipt.CubeID] = true
		if receipt.Challenge != c.Challenge || receipt.ProgramDigest != phaseProgram[phase] {
			return false, false, orderV2Invalid("phase %q does not bind the challenge or program", phase)
		}
		if receipt.StartedAt.IsZero() || receipt.EndedAt.IsZero() || receipt.EndedAt.Before(receipt.StartedAt) ||
			receipt.EndedAt.After(candidateSeal.SignedAt) {
			return false, false, orderV2Invalid("phase %q has invalid times", phase)
		}
		if !previousEnd.IsZero() && receipt.StartedAt.Before(previousEnd) {
			return false, false, orderV2Invalid("phase %q starts before the prior phase ends", phase)
		}
		previousEnd = receipt.EndedAt
		switch phase {
		case OrderV2PhaseTarget:
			if !receipt.Fresh || receipt.InputDigest != c.PackageDigest {
				return false, false, orderV2Invalid("target phase did not install the package on a fresh guest")
			}
		case OrderV2PhaseVerifier, OrderV2PhaseCapture:
			if receipt.InputDigest != c.PackageDigest {
				return false, false, orderV2Invalid("phase %q did not receive the exact package", phase)
			}
		}
		switch receipt.Outcome {
		case OrderV2PhasePass:
		case OrderV2PhaseFail, OrderV2PhaseInconclusive:
			complete, ready = false, false
		default:
			return false, false, orderV2Invalid("phase %q has an unknown outcome", phase)
		}
		if !receipt.Cleanup {
			return false, false, orderV2Invalid("phase %q has unconfirmed cleanup", phase)
		}
	}

	expected := map[string]bool{}
	addFile := func(name string) error {
		if validateAttachmentPath(name) != nil || expected[name] {
			return orderV2Invalid("invalid or repeated evidence file %q", name)
		}
		expected[name] = true
		return nil
	}
	for _, name := range scope.Files {
		if validateAttachmentPath(name) != nil {
			return false, false, orderV2Invalid("scope requires an invalid file name")
		}
		expected[name] = true
	}
	repositories := make([]string, 0, len(repoTasks))
	for id := range repoTasks {
		repositories = append(repositories, id)
	}
	slices.Sort(repositories)
	for _, repository := range repositories {
		if err := addFile(OrderV2SourcePatchName(repository)); err != nil {
			return false, false, err
		}
	}
	for _, task := range scope.Tasks {
		attempt := attempts[task.ID]
		name := OrderV2AttemptPatchName(attempt.ID)
		if err := addFile(name); err != nil {
			return false, false, err
		}
		patch := files[name]
		if c.Manifest[name] != attempt.PatchDigest || digestOfBytes(patch) != attempt.PatchDigest ||
			!bytes.HasPrefix(patch, []byte("diff --git ")) {
			return false, false, orderV2Invalid("attempt %q patch is missing or substituted", attempt.ID)
		}
	}

	// Results bind each criterion to the target, challenge, package, approved
	// fixture and tool, and either an exported proof or sanitized media.
	target := c.Phases[OrderV2PhaseTarget]
	resultByID := map[string]OrderV2Result{}
	manual := orderV2ManualObligations(scope)
	proofKeys := map[string]bool{}
	measuredVisible := map[string]bool{}
	for _, result := range c.Results {
		obligation, ok := orderV2Obligation(scope, result.ID)
		if !ok || resultByID[result.ID].ID != "" {
			return false, false, orderV2Invalid("duplicate or unexpected result %q", result.ID)
		}
		check := scope.Checks[obligation.Check]
		if result.Check != obligation.Check || obligation.Manual != manual[result.ID] {
			return false, false, orderV2Invalid("result %q differs from its approved check", result.ID)
		}
		if result.PackageDigest != c.PackageDigest {
			return false, false, orderV2Invalid("result %q carries evidence from an older or foreign package", result.ID)
		}
		if target.CubeID == "" || result.TargetCubeID != target.CubeID || result.Challenge != c.Challenge {
			return false, false, orderV2Invalid("result %q does not bind the qualified installation", result.ID)
		}
		resultByID[result.ID] = result
		if obligation.Manual {
			if result.Status != OrderV2StatusPendingHuman || result.Actual != "" || result.Unit != "" ||
				result.FixtureDigest != "" || result.ToolDigest != "" || result.RawProofDigest != "" ||
				result.Proof != "" || result.MediaRef != "" {
				return false, false, orderV2Invalid("manual criterion %q is not pending a human judgment", result.ID)
			}
			continue
		}
		switch result.Status {
		case OrderV2StatusPass, OrderV2StatusFail, OrderV2StatusMissing, OrderV2StatusInconclusive:
		default:
			return false, false, orderV2Invalid("result %q has an unknown machine status", result.ID)
		}
		measured := result.Status == OrderV2StatusPass || result.Status == OrderV2StatusFail ||
			result.Status == OrderV2StatusInconclusive && result.RawProofDigest != ""
		if !measured {
			if result.Status == OrderV2StatusInconclusive {
				ready = false
			} else {
				complete, ready = false, false
			}
			if result.Actual != "" || result.Unit != "" || result.FixtureDigest != "" || result.ToolDigest != "" ||
				result.RawProofDigest != "" || result.Proof != "" || result.MediaRef != "" {
				return false, false, orderV2Invalid("unmeasured result %q carries partial evidence", result.ID)
			}
			if _, ok := c.ProofManifest[result.ID]; ok {
				return false, false, orderV2Invalid("unmeasured result %q carries a raw proof", result.ID)
			}
			continue
		}
		if strings.TrimSpace(result.Actual) == "" || strings.TrimSpace(result.Unit) == "" ||
			result.FixtureDigest != check.FixtureDigest || result.ToolDigest != check.ToolDigest {
			return false, false, orderV2Invalid("result %q is not bound to the approved fixture and tool", result.ID)
		}
		raw, ok := c.ProofManifest[result.ID]
		if !ok || raw != result.RawProofDigest || orderV2Digest("raw proof", raw) != nil {
			return false, false, orderV2Invalid("result %q has no bound raw proof", result.ID)
		}
		proofKeys[result.ID] = true
		matches := result.Actual == check.Expected && result.Unit == check.Unit
		switch result.Status {
		case OrderV2StatusPass:
			if !matches {
				return false, false, orderV2Invalid("PASS result %q contradicts the approved measurement", result.ID)
			}
		case OrderV2StatusFail:
			if matches {
				return false, false, orderV2Invalid("FAIL result %q matches the approved measurement", result.ID)
			}
			ready = false
		default:
			ready = false
		}
		fixtureName := OrderV2FixtureName(result.ID)
		if err := addFile(fixtureName); err != nil {
			return false, false, err
		}
		if c.Manifest[fixtureName] != check.FixtureDigest || digestOfBytes(files[fixtureName]) != check.FixtureDigest {
			return false, false, orderV2Invalid("result %q fixture is missing or substituted", result.ID)
		}
		switch check.Family {
		case OrderV2FamilyProgrammatic:
			if result.MediaRef != "" || result.Proof != OrderV2ProofName(result.ID) {
				return false, false, orderV2Invalid("programmatic result %q is not bound to an exported proof", result.ID)
			}
			proofName := OrderV2ProofName(result.ID)
			if err := addFile(proofName); err != nil {
				return false, false, err
			}
			if c.Manifest[proofName] != raw || digestOfBytes(files[proofName]) != raw {
				return false, false, orderV2Invalid("programmatic result %q proof is missing or substituted", result.ID)
			}
		case OrderV2FamilyVisible:
			if result.Proof != "" || result.MediaRef == "" {
				return false, false, orderV2Invalid("visible result %q requires sanitized media", result.ID)
			}
			measuredVisible[result.ID] = true
		default:
			return false, false, orderV2Invalid("result %q has an unsupported check family", result.ID)
		}
	}
	if len(resultByID) != len(scope.Obligations) {
		return false, false, orderV2Invalid("candidate omits a required observation")
	}

	// Media bindings must be unique and agree with their observation; raw proof
	// stays private, the derivative is sanitized and bound by digest.
	mediaByResult := map[string]OrderV2MediaBinding{}
	mediaIDs := map[string]bool{}
	for _, media := range c.Media {
		result, ok := resultByID[media.Result]
		if !ok || !measuredVisible[media.Result] || mediaByResult[media.Result].ID != "" || mediaIDs[media.ID] {
			return false, false, orderV2Invalid("media binding does not name one visible observation")
		}
		if validateName("media binding", media.ID) != nil || result.MediaRef != media.ID || media.Criterion != media.Result ||
			media.TargetCubeID != result.TargetCubeID || media.Challenge != c.Challenge ||
			media.PackageDigest != c.PackageDigest || media.FixtureDigest != result.FixtureDigest ||
			media.RawProofDigest != result.RawProofDigest {
			return false, false, orderV2Invalid("media binding differs from its observation")
		}
		if media.SanitizerDigest != scope.Programs.Sanitizer || media.Redactions < 1 {
			return false, false, orderV2Invalid("media binding was not sanitized by the approved program")
		}
		if media.RawProofDigest == media.SanitizedDigest {
			return false, false, orderV2Invalid("media derivative is the unredacted raw proof")
		}
		extension := strings.TrimPrefix(path.Ext(media.Derivative), ".")
		if !orderV2MediaExtensions[extension] || media.Derivative != OrderV2MediaName(media.Result, extension) {
			return false, false, orderV2Invalid("media derivative has an unsupported name or format")
		}
		if err := addFile(media.Derivative); err != nil {
			return false, false, err
		}
		if c.Manifest[media.Derivative] != media.SanitizedDigest ||
			digestOfBytes(files[media.Derivative]) != media.SanitizedDigest {
			return false, false, orderV2Invalid("sanitized media derivative is missing or substituted")
		}
		for _, digest := range c.Manifest {
			if digest == media.RawProofDigest {
				return false, false, orderV2Invalid("raw media proof was exported")
			}
		}
		mediaIDs[media.ID] = true
		mediaByResult[media.Result] = media
	}
	for result := range measuredVisible {
		if _, ok := mediaByResult[result]; !ok {
			return false, false, orderV2Invalid("visible observation %q has no sanitized media", result)
		}
	}

	// The manifest is the exact exported attachment set; raw proof digests are
	// recorded separately and every byte is rehashed.
	if len(c.ProofManifest) != len(proofKeys) {
		return false, false, orderV2Invalid("proof manifest has missing or extra entries")
	}
	for id := range c.ProofManifest {
		if !proofKeys[id] {
			return false, false, orderV2Invalid("proof manifest has an unexpected entry")
		}
	}
	if len(expected) != len(c.Manifest) || len(c.Manifest) != len(files) {
		return false, false, fmt.Errorf("%w: unexpected V2 attachment set", ErrAttachmentMismatch)
	}
	var total int64
	for name, digest := range c.Manifest {
		if validateAttachmentPath(name) != nil || orderV2Digest("attachment", digest) != nil {
			return false, false, orderV2Invalid("manifest entry is invalid")
		}
		data, ok := files[name]
		if !ok || int64(len(data)) > MaxAttachmentBytes {
			return false, false, fmt.Errorf("%w: missing V2 attachment", ErrAttachmentMismatch)
		}
		total += int64(len(data))
		if digestOfBytes(data) != digest {
			return false, false, fmt.Errorf("%w: substituted V2 attachment", ErrAttachmentMismatch)
		}
	}
	if total > scope.Limits.AttachmentBytes || len(c.Manifest) > scope.Limits.AttachmentFiles {
		return false, false, orderV2Invalid("candidate exceeds the authorized export limits")
	}
	for name := range expected {
		data, ok := files[name]
		if !ok || len(data) == 0 {
			return false, false, orderV2Invalid("required evidence file %q is missing or empty", name)
		}
		switch {
		case strings.HasSuffix(name, ".md"):
			if len(bytes.TrimSpace(data)) == 0 {
				return false, false, orderV2Invalid("required document %q is empty", name)
			}
		case strings.HasSuffix(name, ".json"):
			document := bytes.TrimSpace(data)
			if !json.Valid(document) || document[0] != '{' || len(bytes.TrimSpace(document[1:len(document)-1])) == 0 {
				return false, false, orderV2Invalid("required document %q is incomplete", name)
			}
		}
	}
	if c.Manifest["package.bin"] != c.PackageDigest {
		return false, false, orderV2Invalid("package bytes differ from the combined package digest")
	}
	if c.Manifest[OrderV2TrialInstructionsFile] != c.TrialInstructions {
		return false, false, orderV2Invalid("trial instructions differ from the sealed digest")
	}

	// Retained corrections must be carried and re-passed unless superseded.
	covered := map[string]bool{}
	for _, id := range c.Corrections {
		if !history.known[id] || covered[id] {
			return false, false, orderV2Invalid("candidate claims an unknown or repeated correction")
		}
		covered[id] = true
	}
	for _, correction := range history.active {
		if !covered[correction.ID] {
			return false, false, orderV2Invalid("candidate omits a retained correction")
		}
		result, ok := resultByID[correction.Criterion]
		if !ok {
			return false, false, orderV2Invalid("retained correction has no replacement observation")
		}
		if result.Status != OrderV2StatusPass {
			ready = false
		}
	}
	return complete, ready, nil
}
