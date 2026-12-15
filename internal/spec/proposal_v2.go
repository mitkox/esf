package spec

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// The V2 compiler implements KTD3 and KTD8. The planner chooses the items,
// examples, owners and scheduling; the operator envelope still defines the
// repositories, readable context, writable roots, approved interfaces, trusted
// check families, limits, budget and risk. A trusted resolver, never the
// planner, binds the exact pinned fixture, measure, unit and expected result of
// each check. Public examples stay separate from those private expectations:
// the planner only sees the family and its approved parameters.
const (
	V2EnvelopeSchema = "esf/order/proposal/envelope/v2"
	V2ProposalSchema = "esf/order/proposal/v2"
	V2FrozenSchema   = "esf/order/proposal/frozen/v2"
)

var (
	v2CheckDigestShape = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	v2PinnedRevision   = regexp.MustCompile(`^[a-f0-9]{40}$`)
)

// Bounds keep one proposal inside the durable V2 unit state and the planner
// context limits. They are deliberately generous for real work and reject
// oversized planner output before it reaches the journal.
const (
	v2ProposalMaxText    = 4096
	v2ProposalMaxItems   = 256
	v2ProposalMaxSources = 4096
)

func v2TextFits(values ...string) bool {
	for _, value := range values {
		if len(value) > v2ProposalMaxText {
			return false
		}
	}
	return true
}

// V2Parameter is one approved check-family parameter. The planner may supply
// only the declared names with the declared type, range and enumerated values.
type V2Parameter struct {
	Type      string
	Enum      []string
	Min, Max  *int64
	MaxLength int
}

// V2CheckFamily is one operator-approved capability family. A manual family is
// a judgment with an assigned role and rubric; it can never stand in for a
// mandatory machine family.
type V2CheckFamily struct {
	Description string
	Measure     string
	Parameters  map[string]V2Parameter
	Mandatory   bool
	Manual      bool
	ManualRole  string
}

// V2Repository is one enrolled repository with its pinned base and the
// operator-approved read and write roots.
type V2Repository struct {
	Base        string
	Read, Write []string
}

// V2Interface is one approved cross-repository interface and its version.
type V2Interface struct{ Version string }

// V2Limits bounds one order's work and per-effect cost.
type V2Limits struct {
	Parallel, MaxTasks, MaxAttempts, Repairs, LifetimeSeconds     int
	AttemptMicros, VerificationMicros, TrialMicros, MaxCostMicros int64
}

// V2Budget is the funding the approved scope makes available. Every phase
// ceiling in it must fit inside the operator's project budget.
type V2Budget struct {
	PlanningMicros, AttemptMicros, VerificationMicros, RepairMicros, TrialMicros, TotalMicros int64
}

// V2Risk is the operator's ordered tier ladder and the highest tier the
// approved scope permits.
type V2Risk struct {
	Tiers []string
	Max   string
}

// V2Person is one eligible person and the roles that person may fill.
type V2Person struct{ Roles []string }

// V2Envelope is the complete operator-defined envelope. A planner can choose
// items inside it but cannot widen any field.
type V2Envelope struct {
	Schema          string
	Project         string
	Repositories    map[string]V2Repository
	Interfaces      map[string]V2Interface
	Checks          map[string]V2CheckFamily
	People          map[string]V2Person
	Roles           map[string]int
	CapabilityOwner string
	Limits          V2Limits
	Budget          V2Budget
	Risk            V2Risk
	Digest          string
}

// Seal binds the envelope to its canonical bytes.
func (e *V2Envelope) Seal() {
	c := *e
	c.Digest = ""
	e.Digest = v2Digest(c)
}

// Sealed reports whether the stored digest still matches the envelope.
func (e V2Envelope) Sealed() bool {
	c := e
	c.Digest = ""
	return e.Digest != "" && e.Digest == v2Digest(c)
}

// V2Source is one recorded input the proposal must account for. Attribution is
// preserved so the owner can trace each promise back to its author and
// revision.
type V2Source struct {
	Text      string
	Author    string
	Revision  uint64
	Mandatory bool
}

// V2SourceRecord is the attribution carried into the compiled proposal.
type V2SourceRecord struct {
	ID        string
	Author    string
	Revision  uint64
	Mandatory bool
}

// V2Citation is one verified discovery reference the planner may bind work to.
type V2Citation struct {
	Repository, Revision, Path, Digest string
	StartLine, EndLine                 int
}

// V2Evidence is the sealed discovery evidence proposal compilation consumes.
type V2Evidence struct {
	Digest            string
	Repositories      map[string]string
	Citations         []V2Citation
	Incomplete        bool
	IncompleteReasons []string
	Unresolved        []string
	Assumptions       []string
}

// V2Disposition accounts for one recorded source.
type V2Disposition struct{ Source, Kind, Reason, DuplicateOf string }

// V2CheckRequest is the planner-visible check request. Executable is never
// accepted from a planner: only the trusted resolver binds the tool.
type V2CheckRequest struct {
	Family     string
	Parameters map[string]string
	Executable string
}

// V2Example is one public observable example. Expected is the public result;
// the private expectation lives in the resolved binding. ProposedTest is
// model-authored supporting evidence and never fills a capability gap.
type V2Example struct {
	ID                                             string
	Sources                                        []string
	Requirement, Given, When, Then, Expected, Unit string
	Check                                          V2CheckRequest
	Tasks                                          []string
	ProposedTest                                   string
}

// V2Task is one planner-chosen work item. Depends is code ancestry (the task
// builds on another task's change); Prerequisites is scheduling (the task waits
// for a task or checkpoint). Observations carry no patch.
type V2Task struct {
	ID            string
	Kind          string
	Owner         string
	Repository    string
	Summary       string
	Citations     []int
	Reads, Writes []string
	Depends       []string
	Prerequisites []string
	Provides      map[string]string
	Requires      map[string]string
	Risk          string
	Executable    string
	Artifacts     []string
	Consumers     []string
}

// V2Checkpoint is one named human gate. WaitsFor names the tasks whose output
// the gate examines before dependent work may continue.
type V2Checkpoint struct {
	ID, Description, Owner string
	WaitsFor               []string
}

// V2Question is one unresolved material choice with its alternatives.
type V2Question struct {
	ID, Description  string
	Sources, Choices []string
}

// V2Proposal is untrusted planner output.
type V2Proposal struct {
	Dispositions []V2Disposition
	Examples     []V2Example
	Tasks        []V2Task
	Checkpoints  []V2Checkpoint
	Questions    []V2Question
	Risks        []string
}

// V2CheckBinding is the trusted resolver's answer: the exact pinned fixture,
// measure, unit and expected result for one check request.
type V2CheckBinding struct {
	Family         string
	Parameters     map[string]string
	PublicExpected string
	Expected       string
	Unit           string
	Measure        string
	FixtureDigest  string
	ToolDigest     string
	Mandatory      bool
	ManualRole     string
	Rubric         string
}

// V2CheckResolver is the trusted capability resolver. A capability is admitted
// only when it returns a pinned binding; a planner cannot author one.
type V2CheckResolver interface {
	ResolveV2Check(request V2CheckRequest) (V2CheckBinding, error)
}

// V2Gap is a visible coverage or capability gap with a proposed test and the
// responsible owner.
type V2Gap struct {
	ID, Kind, Description, ProposedTest, Owner string
	Mandatory                                  bool
}

// V2Cost is the deterministic funding requirement for one proposal.
type V2Cost struct {
	Planning, Attempt, Verification, Repair, Trial int64
}

// Total sums the phase requirements.
func (c V2Cost) Total() int64 { return c.Planning + c.Attempt + c.Verification + c.Repair + c.Trial }

// V2Draft is one compiled proposal. A draft with blockers may be displayed,
// but only a draft without blockers can freeze.
type V2Draft struct {
	Schema             string
	Project            string
	Sources            []string
	SourceRecords      []V2SourceRecord
	EnvelopeDigest     string
	EvidenceDigest     string
	EvidenceIncomplete bool
	EvidenceReasons    []string
	EvidenceUnresolved []string
	Coverage           []V2Disposition
	Exclusions         []string
	Examples           []V2Example
	Tasks              []V2Task
	Checkpoints        []V2Checkpoint
	Questions          []V2Question
	Choices            map[string]string
	Checks             map[string]V2CheckBinding
	Gaps               []V2Gap
	Blockers           []string
	Risks              []string
	MaxRisk            string
	Cost               V2Cost
	Digest             string
}

// Seal binds the draft to its canonical bytes.
func (d *V2Draft) Seal() {
	c := *d
	c.Digest = ""
	d.Digest = v2Digest(c)
}

// Sealed reports whether the stored digest still matches the draft.
func (d V2Draft) Sealed() bool {
	c := d
	c.Digest = ""
	return d.Digest != "" && d.Digest == v2Digest(c)
}

// V2Frozen is the complete proposal, frozen only after required inputs, risk,
// distinct roles, capability pins, budget and coverage pass.
type V2Frozen struct {
	Schema         string
	Project        string
	EnvelopeDigest string
	EvidenceDigest string
	DraftDigest    string
	Coverage       []V2Disposition
	SourceRecords  []V2SourceRecord
	Exclusions     []string
	Risks          []string
	Examples       []V2Example
	Tasks          []V2Task
	Checkpoints    []V2Checkpoint
	Questions      []V2Question
	Choices        map[string]string
	Checks         map[string]V2CheckBinding
	Gaps           []V2Gap
	Roles          map[string][]string
	MaxRisk        string
	Cost           V2Cost
	Digest         string
}

// Seal binds the frozen proposal to its canonical bytes.
func (f *V2Frozen) Seal() {
	c := *f
	c.Digest = ""
	f.Digest = v2Digest(c)
}

// Sealed reports whether the stored digest still matches the frozen proposal.
func (f V2Frozen) Sealed() bool {
	c := f
	c.Digest = ""
	return f.Digest != "" && f.Digest == v2Digest(c)
}

// V2Input is the complete trusted compilation context.
type V2Input struct {
	Sources  map[string]V2Source
	Evidence V2Evidence
	Envelope V2Envelope
	Proposal V2Proposal
	Choices  map[string]string
}

func v2Digest(v any) string {
	data, err := json.Marshal(v)
	if err != nil {
		return "unhashable"
	}
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// ValidateV2Envelope checks every operator-defined field the planner cannot
// widen. It never consults planner output.
func ValidateV2Envelope(e V2Envelope) error {
	var problems []string
	bad := func(format string, args ...any) { problems = append(problems, fmt.Sprintf(format, args...)) }
	if e.Schema != "" && e.Schema != V2EnvelopeSchema {
		bad("unknown envelope schema %q", e.Schema)
	}
	if !validID.MatchString(e.Project) {
		bad("missing project")
	}
	if len(e.Repositories) == 0 {
		bad("no enrolled repositories")
	}
	for name, repo := range e.Repositories {
		if len(repo.Read) > v2ProposalMaxItems || len(repo.Write) > v2ProposalMaxItems {
			bad("repository %q has too many roots", name)
		}
		if !validID.MatchString(name) {
			bad("invalid repository name %q", name)
			continue
		}
		if !v2PinnedRevision.MatchString(repo.Base) {
			bad("repository %q needs a pinned base revision", name)
		}
		for _, p := range repo.Read {
			if !validWorkPath(p) {
				bad("repository %q has an unsafe readable root %q", name, p)
			}
		}
		for _, p := range repo.Write {
			if !validWorkPath(p) {
				bad("repository %q has an unsafe writable root %q", name, p)
			}
		}
	}
	for name, it := range e.Interfaces {
		if !validID.MatchString(name) || strings.TrimSpace(it.Version) == "" {
			bad("invalid or unversioned interface %q", name)
		}
	}
	for name, family := range e.Checks {
		if !v2TextFits(family.Description, family.Measure) {
			bad("check family %q has oversized text", name)
		}
		if !validID.MatchString(name) {
			bad("invalid check family name %q", name)
			continue
		}
		if family.Manual {
			if !validID.MatchString(family.ManualRole) {
				bad("manual check family %q needs an assigned role", name)
			}
		} else if family.ManualRole != "" {
			bad("machine check family %q cannot declare a manual role", name)
		}
		for param, def := range family.Parameters {
			if !validID.MatchString(param) {
				bad("check family %q has an invalid parameter name %q", name, param)
				continue
			}
			switch def.Type {
			case "string":
				if def.Min != nil || def.Max != nil {
					bad("check family %q parameter %q has a numeric range", name, param)
				}
			case "integer", "number":
				if def.MaxLength != 0 {
					bad("check family %q parameter %q has a text length", name, param)
				}
				if def.Min != nil && def.Max != nil && *def.Min > *def.Max {
					bad("check family %q parameter %q has an inverted range", name, param)
				}
			case "boolean":
				if def.Enum != nil || def.Min != nil || def.Max != nil || def.MaxLength != 0 {
					bad("check family %q parameter %q over-constrains a boolean", name, param)
				}
			default:
				bad("check family %q parameter %q has an unknown type %q", name, param, def.Type)
			}
			if def.Enum != nil && def.Type != "string" {
				bad("check family %q parameter %q enumerates a non-string", name, param)
			}
		}
	}
	if len(e.People) == 0 {
		bad("no eligible people")
	}
	for person, p := range e.People {
		if !validID.MatchString(person) || len(p.Roles) == 0 {
			bad("person %q has no valid roles", person)
		}
	}
	for role, slots := range e.Roles {
		if !validID.MatchString(role) || slots < 1 || slots > len(e.People) {
			bad("required role %q needs distinct eligible people", role)
			continue
		}
		eligible := 0
		for _, p := range e.People {
			if slices.Contains(p.Roles, role) {
				eligible++
			}
		}
		if eligible < slots {
			bad("required role %q needs %d eligible people", role, slots)
		}
	}
	if _, ok := e.People[e.CapabilityOwner]; !ok {
		bad("missing capability owner")
	}
	l := e.Limits
	if l.Parallel < 1 || l.Parallel > 32 || l.MaxTasks < 1 || l.MaxTasks > 1000 ||
		l.MaxAttempts < l.MaxTasks || l.MaxAttempts > 1000 || l.Repairs < 0 || l.Repairs > 10 ||
		l.LifetimeSeconds < 1 || l.LifetimeSeconds > 604800 ||
		l.AttemptMicros < 1 || l.VerificationMicros < 1 || l.TrialMicros < 0 || l.MaxCostMicros < 1 {
		bad("unbounded or invalid limits")
	}
	for _, micros := range []int64{l.AttemptMicros, l.VerificationMicros, l.TrialMicros, l.MaxCostMicros} {
		if micros > 1<<50 {
			bad("limit exceeds the integer range")
		}
	}
	b := e.Budget
	if b.PlanningMicros < 1 || b.AttemptMicros < 1 || b.VerificationMicros < 1 ||
		b.RepairMicros < 0 || b.TrialMicros < 0 || b.TotalMicros < 1 {
		bad("unfunded or invalid budget")
	}
	if b.PlanningMicros+b.AttemptMicros+b.VerificationMicros+b.RepairMicros+b.TrialMicros > 1<<52 {
		bad("budget exceeds the integer range")
	}
	if b.TotalMicros > l.MaxCostMicros {
		bad("budget exceeds the approved order ceiling")
	}
	if len(e.Risk.Tiers) == 0 || !slices.Contains(e.Risk.Tiers, e.Risk.Max) {
		bad("risk ladder or maximum tier is invalid")
	}
	slices.Sort(problems)
	problems = slices.Compact(problems)
	if len(problems) > 0 {
		return errors.New(strings.Join(problems, "; "))
	}
	return nil
}

func v2RiskRank(tiers []string, tier string) int {
	return slices.Index(tiers, tier)
}

func v2UnderRoots(path string, roots []string) bool {
	for _, root := range roots {
		if path == root || strings.HasPrefix(path, root+"/") {
			return true
		}
	}
	return false
}

func v2CheckParameters(family V2CheckFamily, params map[string]string) error {
	var problems []string
	for name, def := range family.Parameters {
		value, ok := params[name]
		if !ok {
			problems = append(problems, fmt.Sprintf("parameter %q is required", name))
			continue
		}
		switch def.Type {
		case "string":
			if def.MaxLength > 0 && len([]rune(value)) > def.MaxLength {
				problems = append(problems, fmt.Sprintf("parameter %q exceeds %d characters", name, def.MaxLength))
			}
			if def.Enum != nil && !slices.Contains(def.Enum, value) {
				problems = append(problems, fmt.Sprintf("parameter %q is not an approved value", name))
			}
		case "integer":
			parsed, err := strconv.ParseInt(value, 10, 64)
			if err != nil {
				problems = append(problems, fmt.Sprintf("parameter %q is not an integer", name))
				continue
			}
			if def.Min != nil && parsed < *def.Min {
				problems = append(problems, fmt.Sprintf("parameter %q is below its approved range", name))
			}
			if def.Max != nil && parsed > *def.Max {
				problems = append(problems, fmt.Sprintf("parameter %q is above its approved range", name))
			}
		case "number":
			parsed, err := strconv.ParseFloat(value, 64)
			if err != nil {
				problems = append(problems, fmt.Sprintf("parameter %q is not a number", name))
				continue
			}
			if def.Min != nil && parsed < float64(*def.Min) {
				problems = append(problems, fmt.Sprintf("parameter %q is below its approved range", name))
			}
			if def.Max != nil && parsed > float64(*def.Max) {
				problems = append(problems, fmt.Sprintf("parameter %q is above its approved range", name))
			}
		case "boolean":
			if _, err := strconv.ParseBool(value); err != nil {
				problems = append(problems, fmt.Sprintf("parameter %q is not a boolean", name))
			}
		}
	}
	for name := range params {
		if _, ok := family.Parameters[name]; !ok {
			problems = append(problems, fmt.Sprintf("parameter %q is not approved", name))
		}
	}
	slices.Sort(problems)
	problems = slices.Compact(problems)
	if len(problems) > 0 {
		return errors.New(strings.Join(problems, "; "))
	}
	return nil
}

func v2CheckEvidence(evidence V2Evidence, env V2Envelope) error {
	var problems []string
	bad := func(format string, args ...any) { problems = append(problems, fmt.Sprintf(format, args...)) }
	if len(evidence.Citations) > 0 && evidence.Repositories == nil {
		bad("discovery evidence cites files without pinned revisions")
	}
	for name, repo := range env.Repositories {
		if revision, ok := evidence.Repositories[name]; ok && revision != repo.Base {
			bad("repository %q was discovered at another revision", name)
		}
	}
	for i, citation := range evidence.Citations {
		if !v2PinnedRevision.MatchString(citation.Revision) {
			bad("citation %d has no pinned revision", i)
			continue
		}
		if revision, ok := evidence.Repositories[citation.Repository]; ok && revision != citation.Revision {
			bad("citation %d does not match its repository revision", i)
		}
		if !validWorkPath(citation.Path) {
			bad("citation %d has an unsafe path", i)
		}
		if !v2CheckDigestShape.MatchString(citation.Digest) {
			bad("citation %d has no content digest", i)
		}
	}
	slices.Sort(problems)
	problems = slices.Compact(problems)
	if len(problems) > 0 {
		return errors.New(strings.Join(problems, "; "))
	}
	return nil
}

func v2BindingPinned(binding V2CheckBinding, family V2CheckFamily) error {
	if binding.ManualRole != "" {
		if !family.Manual || binding.ManualRole != family.ManualRole {
			return errors.New("manual judgment is not allowed for this family")
		}
		if strings.TrimSpace(binding.Rubric) == "" {
			return errors.New("manual binding has no rubric")
		}
		return nil
	}
	if family.Manual {
		return errors.New("manual family was not resolved by its assigned role")
	}
	if binding.Expected == "" || binding.Unit == "" || binding.Measure == "" {
		return errors.New("missing pinned expected result, unit or measure")
	}
	if !v2CheckDigestShape.MatchString(binding.FixtureDigest) || !v2CheckDigestShape.MatchString(binding.ToolDigest) {
		return errors.New("missing pinned fixture or tool digest")
	}
	if binding.Mandatory != family.Mandatory {
		return errors.New("resolver changed the family's mandatory flag")
	}
	if family.Measure != "" && binding.Measure != family.Measure {
		return errors.New("resolver changed the approved measure")
	}
	return nil
}

func v2SortTasks(tasks map[string]V2Task, checkpoints map[string]V2Checkpoint, deps map[string][]string) ([]V2Task, []V2Checkpoint) {
	nodes := make([]string, 0, len(tasks)+len(checkpoints))
	for id := range tasks {
		nodes = append(nodes, id)
	}
	for id := range checkpoints {
		nodes = append(nodes, id)
	}
	slices.Sort(nodes)
	remaining := make(map[string]int, len(nodes))
	for _, id := range nodes {
		remaining[id] = len(deps[id])
	}
	dependents := map[string][]string{}
	for _, id := range nodes {
		for _, dep := range deps[id] {
			dependents[dep] = append(dependents[dep], id)
		}
	}
	for id := range dependents {
		slices.Sort(dependents[id])
	}
	var ordered []string
	emitted := map[string]bool{}
	for len(ordered) < len(nodes) {
		progress := false
		for _, id := range nodes {
			if emitted[id] || remaining[id] != 0 {
				continue
			}
			emitted[id] = true
			for _, child := range dependents[id] {
				remaining[child]--
			}
			ordered = append(ordered, id)
			progress = true
			break
		}
		if !progress {
			break
		}
	}
	var outTasks []V2Task
	var outCheckpoints []V2Checkpoint
	for _, id := range ordered {
		if t, ok := tasks[id]; ok {
			outTasks = append(outTasks, t)
		} else if c, ok := checkpoints[id]; ok {
			outCheckpoints = append(outCheckpoints, c)
		}
	}
	return outTasks, outCheckpoints
}

func v2FindCycle(nodes []string, deps map[string][]string) []string {
	state := map[string]int{}
	var stack []string
	var cycle []string
	var visit func(string) bool
	visit = func(id string) bool {
		state[id] = 1
		stack = append(stack, id)
		for _, dep := range deps[id] {
			if state[dep] == 1 {
				start := slices.Index(stack, dep)
				if start >= 0 {
					cycle = append(slices.Clone(stack[start:]), dep)
				}
				return true
			}
			if state[dep] == 0 && visit(dep) {
				return true
			}
		}
		stack = stack[:len(stack)-1]
		state[id] = 2
		return false
	}
	for _, id := range nodes {
		if state[id] == 0 && visit(id) {
			break
		}
	}
	return cycle
}

func v2DependsOn(deps map[string][]string, node, target string) bool {
	seen := map[string]bool{}
	stack := slices.Clone(deps[node])
	for len(stack) > 0 {
		next := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if next == target {
			return true
		}
		if seen[next] {
			continue
		}
		seen[next] = true
		stack = append(stack, deps[next]...)
	}
	return false
}

func v2RoleAssignment(people map[string]V2Person, required map[string]int) (map[string][]string, error) {
	eligible := map[string][]string{}
	for person, p := range people {
		for _, role := range p.Roles {
			eligible[role] = append(eligible[role], person)
		}
	}
	for role := range eligible {
		slices.Sort(eligible[role])
	}
	roles := slices.Sorted(maps.Keys(required))
	assigned := map[string]string{}
	slots := map[string][]string{}
	var fill func(role string, visited map[string]bool) bool
	fill = func(role string, visited map[string]bool) bool {
		if visited[role] {
			return false
		}
		visited[role] = true
		for _, person := range eligible[role] {
			if old, ok := assigned[person]; !ok || fill(old, visited) {
				assigned[person] = role
				return true
			}
		}
		return false
	}
	for _, role := range roles {
		for range required[role] {
			if !fill(role, map[string]bool{}) {
				return nil, fmt.Errorf("required role %q needs distinct eligible people", role)
			}
		}
	}
	for person, role := range assigned {
		slots[role] = append(slots[role], person)
	}
	for role := range slots {
		slices.Sort(slots[role])
	}
	return slots, nil
}

// CompileV2 validates untrusted planner output against the sealed discovery
// evidence and the operator envelope. Structural violations return an error;
// owner-actionable gaps become visible blockers on the returned draft.
func CompileV2(in V2Input, resolver V2CheckResolver) (V2Draft, error) {
	env := in.Envelope
	if env.Schema == "" {
		env.Schema = V2EnvelopeSchema
	}
	if err := ValidateV2Envelope(env); err != nil {
		return V2Draft{}, fmt.Errorf("operator envelope: %w", err)
	}
	sealedEnv := env
	sealedEnv.Seal()
	if env.Digest != "" && env.Digest != sealedEnv.Digest {
		return V2Draft{}, errors.New("operator envelope changed after sealing")
	}
	env = sealedEnv
	if len(in.Sources) == 0 {
		return V2Draft{}, errors.New("V2 proposal needs recorded sources")
	}
	if len(in.Sources) > v2ProposalMaxSources || len(in.Proposal.Dispositions) > v2ProposalMaxSources ||
		len(in.Proposal.Examples) > v2ProposalMaxItems || len(in.Proposal.Questions) > 64 ||
		len(in.Proposal.Checkpoints) > 64 {
		return V2Draft{}, errors.New("V2 proposal exceeds the bounded planning size")
	}
	if strings.TrimSpace(in.Evidence.Digest) == "" {
		return V2Draft{}, errors.New("V2 proposal needs sealed discovery evidence")
	}
	if err := v2CheckEvidence(in.Evidence, env); err != nil {
		return V2Draft{}, err
	}

	d := V2Draft{
		Schema: V2ProposalSchema, Project: env.Project,
		EnvelopeDigest: env.Digest, EvidenceDigest: in.Evidence.Digest,
		EvidenceIncomplete: in.Evidence.Incomplete, EvidenceReasons: slices.Clone(in.Evidence.IncompleteReasons),
		EvidenceUnresolved: slices.Clone(in.Evidence.Unresolved), Risks: slices.Clone(in.Proposal.Risks),
	}
	slices.Sort(d.EvidenceReasons)
	slices.Sort(d.EvidenceUnresolved)
	slices.Sort(d.Risks)
	d.Risks = slices.Compact(d.Risks)
	block := func(s string) { d.Blockers = append(d.Blockers, s) }

	sources := slices.Sorted(maps.Keys(in.Sources))
	d.Sources = sources
	for _, id := range sources {
		src := in.Sources[id]
		d.SourceRecords = append(d.SourceRecords, V2SourceRecord{ID: id, Author: src.Author, Revision: src.Revision, Mandatory: src.Mandatory})
	}

	coverage := slices.Clone(in.Proposal.Dispositions)
	slices.SortFunc(coverage, func(a, b V2Disposition) int { return strings.Compare(a.Source, b.Source) })
	d.Coverage = coverage
	covered := map[string]V2Disposition{}
	for _, v := range coverage {
		src, ok := in.Sources[v.Source]
		if !ok || covered[v.Source].Source != "" {
			return d, fmt.Errorf("unknown or repeated source %q", v.Source)
		}
		if !v2TextFits(v.Reason) {
			return d, errors.New("source disposition reason exceeds the bound")
		}
		covered[v.Source] = v
		switch v.Kind {
		case "requirement":
		case "duplicate":
			if v.DuplicateOf == v.Source || in.Sources[v.DuplicateOf].Text != src.Text {
				block(v.Source + ": inaccurate duplicate")
			}
		case "context", "excluded":
			if src.Mandatory || strings.TrimSpace(v.Reason) == "" {
				block(v.Source + ": required or unjustified omission")
				continue
			}
			d.Exclusions = append(d.Exclusions, v.Source+": "+v.Reason)
		case "unresolved":
			block(v.Source + ": unresolved")
		default:
			return d, errors.New("unknown source disposition")
		}
	}
	for _, id := range sources {
		if covered[id].Source == "" {
			block(id + ": missing disposition")
		}
	}
	slices.Sort(d.Exclusions)

	questions := map[string]V2Question{}
	for _, q := range in.Proposal.Questions {
		if !validID.MatchString(q.ID) || questions[q.ID].ID != "" || len(q.Sources) == 0 || len(q.Choices) < 2 ||
			len(q.Choices) > 16 || !v2TextFits(q.Description) {
			return d, errors.New("invalid resolution alternatives")
		}
		for _, src := range q.Sources {
			if _, ok := in.Sources[src]; !ok {
				return d, errors.New("unknown question source")
			}
		}
		questions[q.ID] = q
	}
	d.Questions = make([]V2Question, 0, len(questions))
	for _, id := range slices.Sorted(maps.Keys(questions)) {
		d.Questions = append(d.Questions, questions[id])
	}
	d.Choices = maps.Clone(in.Choices)
	for _, q := range d.Questions {
		if choice := in.Choices[q.ID]; choice == "" || !slices.Contains(q.Choices, choice) {
			block(q.ID + ": resolution required")
		}
	}
	for id := range in.Choices {
		if _, ok := questions[id]; !ok {
			block(id + ": obsolete resolution")
		}
	}
	for _, id := range d.EvidenceUnresolved {
		if _, ok := questions[id]; !ok {
			block("discovery question " + id + ": missing resolution")
		}
	}

	tasks := map[string]V2Task{}
	for _, task := range in.Proposal.Tasks {
		if err := v2ValidateTask(task, env, in.Evidence); err != nil {
			return d, err
		}
		if tasks[task.ID].ID != "" {
			return d, fmt.Errorf("repeated task %q", task.ID)
		}
		tasks[task.ID] = task
	}
	if len(tasks) == 0 {
		return d, errors.New("V2 proposal has no tasks")
	}
	if len(tasks) > env.Limits.MaxTasks {
		return d, fmt.Errorf("proposal has %d tasks; the envelope allows %d", len(tasks), env.Limits.MaxTasks)
	}

	checkpoints := map[string]V2Checkpoint{}
	for _, checkpoint := range in.Proposal.Checkpoints {
		if !validID.MatchString(checkpoint.ID) || strings.TrimSpace(checkpoint.Description) == "" ||
			!v2TextFits(checkpoint.Description) || len(checkpoint.WaitsFor) > env.Limits.MaxTasks {
			return d, fmt.Errorf("invalid checkpoint %q", checkpoint.ID)
		}
		if _, ok := tasks[checkpoint.ID]; ok {
			return d, fmt.Errorf("checkpoint %q collides with a task", checkpoint.ID)
		}
		if checkpoints[checkpoint.ID].ID != "" {
			return d, fmt.Errorf("repeated checkpoint %q", checkpoint.ID)
		}
		if _, ok := env.People[checkpoint.Owner]; !ok {
			return d, fmt.Errorf("checkpoint %q: unresolved ownership", checkpoint.ID)
		}
		for _, dep := range checkpoint.WaitsFor {
			if _, ok := tasks[dep]; !ok {
				return d, fmt.Errorf("checkpoint %q waits for unknown task %q", checkpoint.ID, dep)
			}
		}
		checkpoints[checkpoint.ID] = checkpoint
	}

	deps := map[string][]string{}
	for _, id := range slices.Sorted(maps.Keys(tasks)) {
		task := tasks[id]
		for _, dep := range task.Depends {
			if _, ok := tasks[dep]; !ok {
				return d, fmt.Errorf("task %q depends on unknown task %q", id, dep)
			}
		}
		node := slices.Clone(task.Depends)
		for _, prereq := range task.Prerequisites {
			if _, ok := tasks[prereq]; !ok {
				if _, checkpoint := checkpoints[prereq]; !checkpoint {
					return d, fmt.Errorf("task %q waits for unknown prerequisite %q", id, prereq)
				}
			}
			node = append(node, prereq)
		}
		deps[id] = node
	}
	for _, id := range slices.Sorted(maps.Keys(checkpoints)) {
		deps[id] = slices.Clone(checkpoints[id].WaitsFor)
	}
	nodes := slices.Sorted(maps.Keys(deps))
	ancestry := map[string][]string{}
	for id, task := range tasks {
		ancestry[id] = slices.Clone(task.Depends)
	}
	if cycle := v2FindCycle(slices.Sorted(maps.Keys(ancestry)), ancestry); cycle != nil {
		return d, fmt.Errorf("code ancestry cycle through task %q: %s", cycle[0], strings.Join(cycle, " -> "))
	}
	if cycle := v2FindCycle(nodes, deps); cycle != nil {
		responsible := cycle[0]
		for _, id := range cycle {
			if _, ok := tasks[id]; ok {
				responsible = id
				break
			}
		}
		return d, fmt.Errorf("scheduling cycle through task %q: %s", responsible, strings.Join(cycle, " -> "))
	}
	providers := map[string]string{}
	for _, id := range slices.Sorted(maps.Keys(tasks)) {
		for _, name := range slices.Sorted(maps.Keys(tasks[id].Provides)) {
			if prior, ok := providers[name]; ok {
				return d, fmt.Errorf("interface %q is provided by %q and %q", name, prior, id)
			}
			providers[name] = id
		}
	}
	for _, id := range slices.Sorted(maps.Keys(tasks)) {
		task := tasks[id]
		for _, dep := range task.Depends {
			if tasks[dep].Repository == task.Repository {
				continue
			}
			approved := false
			for name, version := range task.Requires {
				if provided, ok := tasks[dep].Provides[name]; ok && provided == version {
					approved = true
					break
				}
			}
			if !approved {
				return d, fmt.Errorf("task %q depends on %q across repositories without an approved interface", id, dep)
			}
		}
		for name, version := range task.Requires {
			provider := ""
			for _, other := range slices.Sorted(maps.Keys(tasks)) {
				if other == id {
					continue
				}
				if got, ok := tasks[other].Provides[name]; ok && got == version {
					provider = other
					break
				}
			}
			if provider == "" {
				return d, fmt.Errorf("task %q requires interface %q version %q without a provider", id, name, version)
			}
			if !v2DependsOn(ancestry, id, provider) {
				return d, fmt.Errorf("task %q requires interface %q from %q outside its code ancestry", id, name, provider)
			}
		}
	}
	for i, a := range slices.Sorted(maps.Keys(tasks)) {
		for _, b := range slices.Sorted(maps.Keys(tasks))[i+1:] {
			ta, tb := tasks[a], tasks[b]
			if ta.Repository != tb.Repository || len(ta.Writes) == 0 || len(tb.Writes) == 0 {
				continue
			}
			if !workPathsOverlap(ta.Writes, tb.Writes) {
				continue
			}
			if !v2DependsOn(deps, a, b) && !v2DependsOn(deps, b, a) {
				return d, fmt.Errorf("unordered writes by %q and %q", a, b)
			}
		}
	}
	d.Tasks, d.Checkpoints = v2SortTasks(tasks, checkpoints, deps)

	examples := slices.Clone(in.Proposal.Examples)
	slices.SortFunc(examples, func(a, b V2Example) int { return strings.Compare(a.ID, b.ID) })
	d.Examples = examples
	d.Checks = map[string]V2CheckBinding{}
	usedSources := map[string]bool{}
	usedTasks := map[string]bool{}
	maxRisk := -1
	for _, task := range d.Tasks {
		if rank := v2RiskRank(env.Risk.Tiers, task.Risk); rank > maxRisk {
			maxRisk = rank
		}
	}
	for _, example := range d.Examples {
		if !validID.MatchString(example.ID) {
			return d, fmt.Errorf("invalid example %q", example.ID)
		}
		if strings.TrimSpace(example.Requirement) == "" || strings.TrimSpace(example.Given) == "" ||
			strings.TrimSpace(example.When) == "" || strings.TrimSpace(example.Then) == "" {
			block(example.ID + ": missing behavior example")
		}
		if !v2TextFits(example.Requirement, example.Given, example.When, example.Then, example.Expected, example.Unit, example.ProposedTest) ||
			len(example.Sources) > 64 || len(example.Tasks) > env.Limits.MaxTasks {
			return d, fmt.Errorf("example %q exceeds the bounded planning size", example.ID)
		}
		if len(example.Sources) == 0 {
			return d, fmt.Errorf("example %q cites no source", example.ID)
		}
		for _, src := range example.Sources {
			if covered[src].Kind != "requirement" {
				block(src + ": citation does not name a requirement")
			}
			usedSources[src] = true
		}
		if len(example.Tasks) == 0 {
			block(example.ID + ": no producing task")
		}
		for _, id := range example.Tasks {
			if _, ok := tasks[id]; !ok {
				return d, fmt.Errorf("example %q names unknown task %q", example.ID, id)
			}
			usedTasks[id] = true
		}
		family, ok := env.Checks[example.Check.Family]
		if !ok {
			return d, fmt.Errorf("example %q: planner selected check family %q outside the operator envelope", example.ID, example.Check.Family)
		}
		if example.Check.Executable != "" {
			return d, fmt.Errorf("example %q: planner-selected executable", example.ID)
		}
		if err := v2CheckParameters(family, example.Check.Parameters); err != nil {
			return d, fmt.Errorf("example %q: %w", example.ID, err)
		}
		proposedTest := strings.TrimSpace(example.ProposedTest)
		if proposedTest == "" {
			proposedTest = fmt.Sprintf("Add an independently admitted %q capability for %q and bind its pinned fixture, measure, unit and expected result.", example.Check.Family, example.Requirement)
		}
		if resolver == nil {
			d.Gaps = append(d.Gaps, V2Gap{ID: "example:" + example.ID, Kind: "capability", Description: fmt.Sprintf("example %q cites %s but no trusted %q capability is admitted", example.ID, strings.Join(example.Sources, ", "), example.Check.Family), ProposedTest: proposedTest, Owner: env.CapabilityOwner, Mandatory: family.Mandatory})
			if family.Mandatory {
				block(fmt.Sprintf("example %q: mandatory check family %q is withheld", example.ID, example.Check.Family))
			}
			continue
		}
		binding, err := resolver.ResolveV2Check(example.Check)
		if err == nil && binding.ManualRole != "" && !family.Manual {
			d.Gaps = append(d.Gaps, V2Gap{ID: "example:" + example.ID, Kind: "capability", Description: fmt.Sprintf("example %q substitutes manual judgment for machine family %q", example.ID, example.Check.Family), ProposedTest: proposedTest, Owner: env.CapabilityOwner, Mandatory: family.Mandatory})
			if family.Mandatory {
				block(fmt.Sprintf("example %q: manual substitute cannot clear mandatory machine check %q", example.ID, example.Check.Family))
			}
			continue
		}
		if err != nil || v2BindingPinned(binding, family) != nil {
			d.Gaps = append(d.Gaps, V2Gap{ID: "example:" + example.ID, Kind: "capability", Description: fmt.Sprintf("example %q cites %s but the trusted %q capability is unavailable", example.ID, strings.Join(example.Sources, ", "), example.Check.Family), ProposedTest: proposedTest, Owner: env.CapabilityOwner, Mandatory: family.Mandatory})
			if family.Mandatory {
				block(fmt.Sprintf("example %q: mandatory check family %q is withheld", example.ID, example.Check.Family))
			}
			continue
		}
		if binding.Family != example.Check.Family {
			return d, fmt.Errorf("resolver returned family %q for example %q", binding.Family, example.ID)
		}
		if example.Expected != binding.PublicExpected || example.Unit != binding.Unit {
			block(fmt.Sprintf("example %q: planner changed the public acceptance example", example.ID))
			continue
		}
		binding.Parameters = maps.Clone(example.Check.Parameters)
		d.Checks[example.ID] = binding
	}
	for _, checkpoint := range d.Checkpoints {
		for _, id := range checkpoint.WaitsFor {
			usedTasks[id] = true
		}
	}
	for changed := true; changed; {
		changed = false
		for _, id := range slices.Sorted(maps.Keys(tasks)) {
			if !usedTasks[id] {
				continue
			}
			for _, dep := range tasks[id].Depends {
				if !usedTasks[dep] {
					usedTasks[dep] = true
					changed = true
				}
			}
			for _, prereq := range tasks[id].Prerequisites {
				if _, ok := tasks[prereq]; ok && !usedTasks[prereq] {
					usedTasks[prereq] = true
					changed = true
				}
			}
		}
	}
	for _, id := range slices.Sorted(maps.Keys(tasks)) {
		if !usedTasks[id] {
			block(fmt.Sprintf("task %q is not tied to an example or checkpoint", id))
		}
	}
	for src := range in.Sources {
		v := covered[src]
		if v.Source == "" || v.Kind == "requirement" && !usedSources[src] || v.Kind == "duplicate" && !usedSources[v.DuplicateOf] {
			block(src + ": missing disposition or proof")
		}
	}
	machineFamilies := map[string]bool{}
	boundFamilies := map[string]bool{}
	for _, example := range d.Examples {
		binding, ok := d.Checks[example.ID]
		if !ok {
			continue
		}
		boundFamilies[example.Check.Family] = true
		if binding.ManualRole == "" {
			machineFamilies[example.Check.Family] = true
		}
	}
	for _, name := range slices.Sorted(maps.Keys(env.Checks)) {
		family := env.Checks[name]
		if !family.Mandatory {
			continue
		}
		if family.Manual {
			if boundFamilies[name] {
				continue
			}
			d.Gaps = append(d.Gaps, V2Gap{
				ID: "family:" + name, Kind: "capability",
				Description:  fmt.Sprintf("mandatory checkpoint family %q has no admitted manual binding", name),
				ProposedTest: fmt.Sprintf("Assign the %q role and record the rubric for the %q checkpoint.", family.ManualRole, name),
				Owner:        env.CapabilityOwner, Mandatory: true,
			})
			block(fmt.Sprintf("mandatory checkpoint family %q has no admitted manual binding", name))
			continue
		}
		if machineFamilies[name] {
			continue
		}
		d.Gaps = append(d.Gaps, V2Gap{
			ID: "family:" + name, Kind: "capability",
			Description:  fmt.Sprintf("mandatory check family %q has no admitted machine capability", name),
			ProposedTest: fmt.Sprintf("Admit a trusted %q capability and bind it to an observable example.", name),
			Owner:        env.CapabilityOwner, Mandatory: true,
		})
		block(fmt.Sprintf("mandatory check family %q has no admitted machine capability", name))
	}
	if maxRisk >= 0 && env.Risk.Max != "" {
		d.MaxRisk = env.Risk.Tiers[maxRisk]
		if maxRisk > v2RiskRank(env.Risk.Tiers, env.Risk.Max) {
			block(fmt.Sprintf("risk tier %q exceeds the approved maximum %q", d.MaxRisk, env.Risk.Max))
		}
	}
	if in.Evidence.Incomplete {
		block("discovery incomplete: " + strings.Join(in.Evidence.IncompleteReasons, "; "))
	}
	d.Cost = v2Cost(env, d.Tasks, d.Checks)
	slices.SortFunc(d.Gaps, func(a, b V2Gap) int { return strings.Compare(a.ID, b.ID) })
	slices.Sort(d.Blockers)
	d.Blockers = slices.Compact(d.Blockers)
	d.Seal()
	return d, nil
}

func v2Cost(env V2Envelope, tasks []V2Task, checks map[string]V2CheckBinding) V2Cost {
	var cost V2Cost
	for _, task := range tasks {
		switch task.Kind {
		case "code":
			cost.Attempt += env.Limits.AttemptMicros
		case "trial":
			cost.Trial += env.Limits.TrialMicros
		case "sample", "check", "capture":
			// Observation effects are funded from the verification phase; a
			// read-only task consumes no effect budget.
			cost.Verification += env.Limits.VerificationMicros
		}
	}
	for _, binding := range checks {
		if binding.ManualRole == "" {
			cost.Verification += env.Limits.VerificationMicros
		}
	}
	cost.Repair = int64(env.Limits.Repairs) * env.Limits.AttemptMicros
	return cost
}

func v2ValidateTask(task V2Task, env V2Envelope, evidence V2Evidence) error {
	if !validID.MatchString(task.ID) {
		return fmt.Errorf("invalid task %q", task.ID)
	}
	switch task.Kind {
	case "code", "sample", "check", "capture", "trial", "readonly":
	default:
		return fmt.Errorf("task %q: unknown work kind %q", task.ID, task.Kind)
	}
	if strings.TrimSpace(task.Summary) == "" || !v2TextFits(task.Summary) {
		return fmt.Errorf("task %q: missing or oversized summary", task.ID)
	}
	if len(task.Reads) > v2ProposalMaxItems || len(task.Writes) > v2ProposalMaxItems ||
		len(task.Citations) > v2ProposalMaxItems || len(task.Artifacts) > 64 ||
		len(task.Consumers) > 64 || len(task.Depends) > 64 || len(task.Prerequisites) > 64 {
		return fmt.Errorf("task %q exceeds the bounded planning size", task.ID)
	}
	if task.Executable != "" {
		return fmt.Errorf("task %q: planner-selected executable", task.ID)
	}
	if _, ok := env.People[task.Owner]; !ok {
		return fmt.Errorf("task %q: unresolved ownership", task.ID)
	}
	repo, ok := env.Repositories[task.Repository]
	if !ok {
		return fmt.Errorf("task %q names an unenrolled repository", task.ID)
	}
	if revision, pinned := evidence.Repositories[task.Repository]; !pinned || revision != repo.Base {
		return fmt.Errorf("task %q: repository %q is not discovered at its pinned base", task.ID, task.Repository)
	}
	for _, p := range task.Writes {
		if !validWorkPath(p) {
			return fmt.Errorf("task %q: unsafe write path", task.ID)
		}
		if !v2UnderRoots(p, repo.Write) {
			return fmt.Errorf("task %q writes outside the operator-approved roots", task.ID)
		}
	}
	for _, p := range task.Reads {
		if !validWorkPath(p) {
			return fmt.Errorf("task %q: unsafe read path", task.ID)
		}
		if !v2UnderRoots(p, repo.Read) {
			return fmt.Errorf("task %q reads outside the operator-approved context", task.ID)
		}
	}
	if task.Kind == "code" {
		if len(task.Writes) == 0 {
			return fmt.Errorf("task %q: a code task needs a nonempty authorized patch", task.ID)
		}
	} else if len(task.Writes) != 0 {
		return fmt.Errorf("task %q: an observation task cannot write code", task.ID)
	}
	if task.Kind == "sample" && len(task.Artifacts) == 0 {
		return fmt.Errorf("task %q: a sample produces no artifact", task.ID)
	}
	if task.Risk == "" {
		return fmt.Errorf("task %q: missing risk tier", task.ID)
	}
	if !slices.Contains(env.Risk.Tiers, task.Risk) {
		return fmt.Errorf("task %q: unknown risk tier %q", task.ID, task.Risk)
	}
	for _, index := range task.Citations {
		if index < 0 || index >= len(evidence.Citations) {
			return fmt.Errorf("task %q cites unknown evidence", task.ID)
		}
		citation := evidence.Citations[index]
		if citation.Repository != task.Repository || citation.Revision != repo.Base {
			return fmt.Errorf("task %q cites evidence outside its pinned repository", task.ID)
		}
	}
	for _, artifact := range task.Artifacts {
		if strings.TrimSpace(artifact) == "" || len(artifact) > 200 || strings.ContainsAny(artifact, "\x00\r\n") {
			return fmt.Errorf("task %q has an invalid artifact", task.ID)
		}
	}
	for _, consumer := range task.Consumers {
		if strings.TrimSpace(consumer) == "" || len(consumer) > 200 || strings.ContainsAny(consumer, "\x00\r\n") {
			return fmt.Errorf("task %q has an invalid consumer", task.ID)
		}
	}
	if task.Kind == "code" && len(task.Provides) > 0 {
		for name, version := range task.Provides {
			it, ok := env.Interfaces[name]
			if !ok || it.Version != version {
				return fmt.Errorf("task %q provides unapproved interface %q version %q", task.ID, name, version)
			}
		}
	}
	for name, version := range task.Requires {
		it, ok := env.Interfaces[name]
		if !ok {
			return fmt.Errorf("task %q requires unapproved interface %q", task.ID, name)
		}
		if it.Version != version {
			return fmt.Errorf("task %q requires interface %q version %q; the operator approved %q", task.ID, name, version, it.Version)
		}
	}
	return nil
}

// FreezeV2 binds the complete proposal. It refuses to freeze while any blocker,
// unresolved choice, required input, capability pin, role, budget or coverage
// requirement remains unsatisfied, and refuses a revision that removes or
// weakens a mandatory clause, unit or resolved question from the prior freeze.
func FreezeV2(env V2Envelope, draft V2Draft, prior *V2Frozen) (V2Frozen, error) {
	var problems []string
	bad := func(problem string) { problems = append(problems, problem) }
	if err := ValidateV2Envelope(env); err != nil {
		bad(fmt.Sprintf("operator envelope: %v", err))
	}
	sealed := env
	sealed.Seal()
	if !env.Sealed() || env.Digest != sealed.Digest {
		bad("operator envelope is not sealed")
	}
	if draft.Schema != V2ProposalSchema {
		bad("unknown proposal schema")
	}
	if !draft.Sealed() {
		bad("proposal changed after sealing")
	}
	if draft.EnvelopeDigest != sealed.Digest {
		bad("proposal was compiled against another operator envelope")
	}
	if strings.TrimSpace(draft.EvidenceDigest) == "" {
		bad("proposal is not bound to sealed discovery evidence")
	}
	if len(draft.Blockers) > 0 {
		bad("proposal blockers: " + strings.Join(draft.Blockers, "; "))
	}
	if draft.EvidenceIncomplete {
		bad("discovery incomplete: " + strings.Join(draft.EvidenceReasons, "; "))
	}
	covered := map[string]bool{}
	for _, disposition := range draft.Coverage {
		if covered[disposition.Source] {
			bad("source " + disposition.Source + ": repeated disposition")
		}
		covered[disposition.Source] = true
	}
	for _, id := range draft.Sources {
		if !covered[id] {
			bad("source " + id + ": missing disposition")
		}
	}
	if len(draft.Sources) == 0 {
		bad("no recorded sources")
	}
	questions := map[string]V2Question{}
	for _, q := range draft.Questions {
		questions[q.ID] = q
		if choice := draft.Choices[q.ID]; choice == "" || !slices.Contains(q.Choices, choice) {
			bad(q.ID + ": resolution required")
		}
	}
	for _, id := range draft.EvidenceUnresolved {
		if _, ok := questions[id]; !ok {
			bad("discovery question " + id + ": missing resolution")
		}
	}
	machine := map[string]bool{}
	bound := map[string]bool{}
	for _, example := range draft.Examples {
		binding, ok := draft.Checks[example.ID]
		if !ok {
			continue
		}
		family, ok := env.Checks[example.Check.Family]
		if !ok {
			bad(fmt.Sprintf("example %q cites an unapproved check family", example.ID))
			continue
		}
		if err := v2BindingPinned(binding, family); err != nil {
			bad(fmt.Sprintf("example %q: %v", example.ID, err))
			continue
		}
		bound[example.Check.Family] = true
		if binding.ManualRole == "" {
			machine[example.Check.Family] = true
		}
	}
	for _, name := range slices.Sorted(maps.Keys(env.Checks)) {
		family := env.Checks[name]
		if !family.Mandatory {
			continue
		}
		if family.Manual {
			if !bound[name] {
				bad(fmt.Sprintf("mandatory checkpoint family %q has no admitted manual binding", name))
			}
			continue
		}
		if !machine[name] {
			bad(fmt.Sprintf("mandatory check family %q has no admitted machine capability", name))
		}
	}
	maxRank := -1
	for _, task := range draft.Tasks {
		rank := v2RiskRank(env.Risk.Tiers, task.Risk)
		if rank > maxRank {
			maxRank = rank
		}
		if rank < 0 {
			bad(fmt.Sprintf("task %q: unknown risk tier", task.ID))
		}
	}
	if maxRank > v2RiskRank(env.Risk.Tiers, env.Risk.Max) {
		bad(fmt.Sprintf("risk tier %q exceeds the approved maximum %q", env.Risk.Max, env.Risk.Tiers[maxRank]))
	}
	roles, err := v2RoleAssignment(env.People, env.Roles)
	if err != nil {
		bad(err.Error())
	}
	cost := v2Cost(env, draft.Tasks, draft.Checks)
	if cost.Attempt > env.Budget.AttemptMicros {
		bad("budget: attempt phase is unfunded")
	}
	if cost.Verification > env.Budget.VerificationMicros {
		bad("budget: verification phase is unfunded")
	}
	if cost.Repair > env.Budget.RepairMicros {
		bad("budget: repair phase is unfunded")
	}
	if cost.Trial > env.Budget.TrialMicros {
		bad("budget: trial phase is unfunded")
	}
	if cost.Total() > env.Budget.TotalMicros {
		bad("budget: total funding is insufficient")
	}
	if prior != nil {
		problems = append(problems, v2Weakened(prior, draft)...)
	}
	slices.Sort(problems)
	problems = slices.Compact(problems)
	if len(problems) > 0 {
		return V2Frozen{}, errors.New(strings.Join(problems, "; "))
	}
	frozen := V2Frozen{
		Schema: V2FrozenSchema, Project: env.Project,
		EnvelopeDigest: sealed.Digest, EvidenceDigest: draft.EvidenceDigest, DraftDigest: draft.Digest,
		Coverage: slices.Clone(draft.Coverage), SourceRecords: slices.Clone(draft.SourceRecords),
		Exclusions: slices.Clone(draft.Exclusions), Risks: slices.Clone(draft.Risks),
		Examples: slices.Clone(draft.Examples), Tasks: slices.Clone(draft.Tasks),
		Checkpoints: slices.Clone(draft.Checkpoints), Questions: slices.Clone(draft.Questions),
		Choices: maps.Clone(draft.Choices), Checks: maps.Clone(draft.Checks), Gaps: slices.Clone(draft.Gaps),
		Roles: roles, MaxRisk: draft.MaxRisk, Cost: cost,
	}
	frozen.Seal()
	return frozen, nil
}

// v2Weakened reports every earlier mandatory clause, unit or resolved question
// the revision removes or weakens, naming exactly what changed.
func v2Weakened(prior *V2Frozen, next V2Draft) []string {
	var problems []string
	add := func(format string, args ...any) { problems = append(problems, fmt.Sprintf(format, args...)) }
	nextCoverage := map[string]V2Disposition{}
	for _, disposition := range next.Coverage {
		nextCoverage[disposition.Source] = disposition
	}
	for _, disposition := range prior.Coverage {
		if disposition.Kind != "requirement" {
			continue
		}
		replacement, ok := nextCoverage[disposition.Source]
		if !ok {
			add("mandatory clause %q was removed", disposition.Source)
			continue
		}
		if replacement.Kind != "requirement" {
			add("mandatory clause %q changed from requirement to %s", disposition.Source, replacement.Kind)
		}
	}
	nextQuestions := map[string]V2Question{}
	for _, q := range next.Questions {
		nextQuestions[q.ID] = q
	}
	for _, q := range prior.Questions {
		if prior.Choices[q.ID] == "" {
			continue
		}
		replacement, ok := nextQuestions[q.ID]
		if !ok {
			add("resolved question %q was removed", q.ID)
			continue
		}
		if !v2QuestionEqual(q, replacement) {
			add("question %q changed after resolution", q.ID)
		}
		if answer := next.Choices[q.ID]; answer != "" && answer != prior.Choices[q.ID] {
			add("resolved answer for question %q changed from %q to %q", q.ID, prior.Choices[q.ID], answer)
		}
	}
	nextExamples := map[string]V2Example{}
	for _, example := range next.Examples {
		nextExamples[example.ID] = example
	}
	for _, example := range prior.Examples {
		replacement, ok := nextExamples[example.ID]
		if !ok {
			add("mandatory example %q was removed", example.ID)
			continue
		}
		for _, src := range example.Sources {
			if !slices.Contains(replacement.Sources, src) {
				add("example %q no longer covers requirement %q", example.ID, src)
			}
		}
		before, hadBefore := prior.Checks[example.ID]
		after, hasAfter := next.Checks[example.ID]
		if hadBefore && !hasAfter {
			add("example %q lost its check binding", example.ID)
			continue
		}
		if !hadBefore || !hasAfter {
			continue
		}
		if before.ManualRole == "" && after.ManualRole != "" {
			add("example %q replaced a machine check with manual judgment", example.ID)
		}
		if before.Family != after.Family {
			add("example %q check family changed from %q to %q", example.ID, before.Family, after.Family)
		}
		if before.Expected != after.Expected {
			add("example %q expected result changed from %q to %q", example.ID, before.Expected, after.Expected)
		}
		if before.Unit != after.Unit {
			add("example %q unit changed from %q to %q", example.ID, before.Unit, after.Unit)
		}
		if before.Measure != after.Measure {
			add("example %q measure changed from %q to %q", example.ID, before.Measure, after.Measure)
		}
		if before.Mandatory && !after.Mandatory {
			add("example %q is no longer a mandatory check", example.ID)
		}
	}
	slices.Sort(problems)
	return slices.Compact(problems)
}

func v2QuestionEqual(a, b V2Question) bool {
	return a.ID == b.ID && a.Description == b.Description &&
		slices.Equal(a.Sources, b.Sources) && slices.Equal(a.Choices, b.Choices)
}

// workPathsOverlap reports whether two path footprints share a directory
// hierarchy. It is shared with the V1 graph so both compilers reject unordered
// writes identically.
func workPathsOverlap(a, b []string) bool {
	for _, p := range a {
		for _, q := range b {
			if strings.HasPrefix(p+"/", q+"/") || strings.HasPrefix(q+"/", p+"/") {
				return true
			}
		}
	}
	return false
}

// validWorkPath reports whether p is a safe relative path inside a repository.
func validWorkPath(p string) bool {
	return fs.ValidPath(p) && p != "." && !strings.ContainsAny(p, "\\\x00") && !strings.Contains("/"+p+"/", "/.git/")
}
