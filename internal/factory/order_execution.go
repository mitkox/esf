package factory

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/mitkox/esf/internal/agentharness"
	"github.com/mitkox/esf/internal/evidence"
	"github.com/mitkox/esf/internal/repository"
	"github.com/mitkox/esf/internal/sandbox"
	"github.com/mitkox/esf/internal/spec"
)

type orderObservation struct {
	Isolation OrderIsolationRecord
	Usage     OrderUsage
}
type orderAttempt struct {
	encodedBytes int
	Job          OrderJob
	Observations map[string]orderObservation
	Delta        repository.OrderDelta
	Packet       string
	Candidate    evidence.OrderCandidate
}
type orderPacket struct {
	Item                                   spec.Task
	Scope, InputTree, Model, PromptVersion string
	Generation                             uint64
	Criteria                               []spec.Criterion
	Choices, Dependencies                  map[string]string
	Returns                                []OrderFeedback
	Previous                               []evidence.OrderResult
}

func (d *OrderDesk) limitFor(purpose string) int64 {
	if purpose == "agent" {
		return d.policy.Limits.AttemptMicros
	}
	return d.policy.Limits.VerificationMicros / 3
}
func (d *OrderDesk) packet(s WorkOrder, t spec.Task, inputTree string) orderPacket {
	p := orderPacket{Item: t, Scope: s.Scope.Digest, Generation: s.Generation, InputTree: inputTree, Model: d.policy.Runtime.Model, PromptVersion: d.policy.Runtime.PromptVersion, Choices: s.Draft.Choices, Dependencies: map[string]string{}}
	for _, id := range t.Ancestors {
		p.Dependencies[id] = s.Run.Outputs[id]
	}
	for _, c := range s.Draft.Criteria {
		if slices.Contains(t.Criteria, c.ID) {
			c.Expected = d.policy.Catalog.Checks[c.Check].PublicExpected
			p.Criteria = append(p.Criteria, c)
		}
	}
	for _, f := range s.Feedback {
		if f.Item == t.ID && !d.superseded(s, f.ID) {
			p.Returns = append(p.Returns, f)
		}
	}
	if len(s.Prior) > 0 {
		rows := orderRows(s.Prior[len(s.Prior)-1])
		for _, id := range t.Criteria {
			if r, ok := rows[id]; ok {
				p.Previous = append(p.Previous, evidence.OrderResult{ID: r.ID, Status: r.Status})
			}
		}
		for _, f := range p.Returns {
			if r, ok := rows[f.ID]; ok {
				p.Previous = append(p.Previous, evidence.OrderResult{ID: r.ID, Status: r.Status})
			}
		}
	}
	return p
}

func (d *OrderDesk) execute(ctx context.Context, r *Runtime, job OrderJob) (string, error) {
	s, id, err := d.resolve(job)
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithDeadline(ctx, s.Expires)
	defer cancel()
	if err = d.claim(job); err != nil {
		return "", err
	}
	// A private copy is essential because sibling jobs may share a worker.
	worker := *d
	a := &orderAttempt{Job: job, Observations: map[string]orderObservation{}}
	worker.attempt = a
	if id == "" {
		if s.Run.OutputBytes <= 0 || s.Run.OutputBytes > orderExportBytes {
			return "", errors.New("unfunded assembly size")
		}
		changes := map[string]repository.OrderDelta{}
		for item, hash := range s.Run.Outputs {
			prior, err := d.readAttempt(s, hash)
			if err != nil {
				return "", err
			}
			if prior.encodedBytes != s.Run.Sizes[item] {
				return "", errors.New("attempt size mismatch")
			}
			changes[item] = prior.Delta
		}
		a.Candidate, err = worker.qualify(ctx, r, s, changes)
	} else {
		task, ok := findOrderTask(s, id)
		if !ok {
			return "", errors.New("unknown reserved task")
		}
		err = worker.runTask(ctx, r, s, task)
	}
	if err != nil {
		return "", err
	}
	if _, _, err = d.resolve(job); err != nil {
		return "", err
	}
	raw, err := json.Marshal(a)
	if err != nil {
		return "", err
	}
	return d.storeBlob(s.ID, raw)
}
func findOrderTask(s WorkOrder, id string) (spec.Task, bool) {
	for _, t := range s.Draft.Graph {
		if t.ID == id {
			return t, true
		}
	}
	return spec.Task{}, false
}
func (d *OrderDesk) readAttempt(s WorkOrder, hash string) (orderAttempt, error) {
	var a orderAttempt
	b, err := d.blob(s, hash)
	if err != nil {
		return a, err
	}
	err = decodeOrder(b, &a)
	a.encodedBytes = len(b)
	return a, err
}

func (c Config) OrderHarnessDigest(name string) (string, error) {
	h, ok := c.Harnesses[name]
	if !ok {
		return "", errors.New("unknown harness")
	}
	// Orders use a preinstalled, non-root adapter with external workload
	// identity. Never stage host binaries, environment or provider sessions.
	if h.Type != "generic" || !strings.HasPrefix(h.Executable, "/opt/") || filepath.Clean(h.Executable) != h.Executable ||
		h.Binary != "" || h.BinarySHA256 != "" || h.Preinstalled || len(h.Packages) > 0 || len(h.PassEnv) > 0 ||
		len(h.ProviderFiles) > 0 || h.CatalogCache != "" || h.APIKeyEnv != "" || h.APIKeyFile != "" || h.CredentialMode != "" ||
		h.PromptMode != string(agentharness.PromptStdinFile) || h.Model == "" || strings.TrimSpace(h.Model) != h.Model ||
		!slices.Contains(h.Args, "{{model}}") && !(h.ModelFlag != "" && slices.Contains(h.Args, agentharness.ModelArgsPlaceholder)) {
		return "", errors.New("protected work requires an installed generic stdin harness with explicit model selection and no host credentials")
	}
	return digestOf(h), nil
}

func (p OrderRuntime) agentProgram(cfg Config) (OrderProgram, error) {
	pin, err := cfg.OrderHarnessDigest(p.Harness)
	h := cfg.Harnesses[p.Harness]
	if err != nil || pin != p.HarnessDigest || p.Model == "" || h.Model != p.Model || !evidenceDigestShapePattern.MatchString(p.AgentDigest) {
		return OrderProgram{}, errors.New("unapproved protected harness, agent digest or model")
	}
	return OrderProgram{Path: h.Executable, Digest: p.AgentDigest}, nil
}

func (d *OrderDesk) runTask(ctx context.Context, r *Runtime, s WorkOrder, t spec.Task) error {
	p := d.policy.Runtime
	h, err := r.Harnesses.Resolve(p.Harness)
	program, pinErr := p.agentProgram(r.Config)
	if err != nil || pinErr != nil {
		return errors.New("unapproved harness")
	}
	if v, ok := h.(agentharness.ModelValidator); ok {
		if err = v.ValidateModel(p.Model); err != nil {
			return err
		}
	}
	repo := d.policy.Repositories[t.Repository]
	const dest = "/workspace/repo"
	return d.withCube(ctx, r.Provider, s.ID, "agent", func(ctx context.Context, sb sandbox.Sandbox) error {
		if err := program.verify(ctx, sb); err != nil {
			return err
		}
		req := repository.Request{Kind: repository.SourceRemote, URL: repo.Source, Revision: repo.Base, DestDir: dest}
		baseline, err := r.Repos.Prepare(ctx, sb, req)
		if err != nil || baseline.SHA != repo.Base || baseline.Status != "" {
			return errors.New("base unavailable")
		}
		ids := orderRepoAncestors(s.Draft.Graph, t)
		var changes []repository.OrderDelta
		for _, id := range t.Ancestors {
			if slices.Contains(ids, id) {
				continue
			}
			prior, err := d.readAttempt(s, s.Run.Outputs[id])
			if err != nil {
				return err
			}
			if err = sb.WriteFile(ctx, "/workspace/dependency-"+id+".patch", prior.Delta.Patch); err != nil {
				return err
			}
		}
		for _, id := range ids {
			prior, err := d.readAttempt(s, s.Run.Outputs[id])
			if err != nil {
				return err
			}
			changes = append(changes, prior.Delta)
		}

		if hash := s.Run.Previous[t.ID]; hash != "" {
			prior, err := d.readAttempt(s, hash)
			if err != nil {
				return err
			}
			if err = sb.WriteFile(ctx, "/workspace/previous.patch", prior.Delta.Patch); err != nil {
				return err
			}
		}
		staged, err := repository.StageOrder(ctx, sb, dest, repo.Base, changes)
		if err != nil {
			return err
		}
		if err = h.Provision(ctx, sb); err != nil {
			return err
		}
		a := d.attempt
		packet, err := json.Marshal(d.packet(s, t, staged.OutputTree))
		if err != nil || len(packet) > d.policy.ContextBytes {
			return errors.New("packet too large")
		}
		a.Packet = digestOfBytes(packet)
		if _, _, err = d.resolve(a.Job); err != nil {
			return err
		}
		task := agentharness.Task{RunID: a.Job.Token, Prompt: string(packet), PromptPath: "/workspace/.esf-task.json", RepositoryDir: dest, Model: p.Model, Timeout: time.Duration(p.TimeoutSeconds) * time.Second}
		result, err := h.Run(ctx, sb, task)
		if err != nil || !result.Succeeded() || result.Model != p.Model || result.Harness != h.Name() {
			return errors.New("agent execution failed")
		}
		delta, err := repository.CaptureOrder(ctx, sb, dest, staged, t.Paths)
		if err != nil {
			return err
		}
		delta.ItemID, delta.DependsOn, delta.AllowedPaths = t.ID, ids, t.Paths
		a.Delta = delta
		return nil
	})
}

// ── V2 attempt admission and settlement (U8) ────────────────────────────────
//
// One order runs several independent tasks in parallel. Each attempt is its own
// durable record: a unique ID, a lease bound to the authorized order and task
// generation, a staged base, the task's allowed paths and its own cancellation
// handle. StageOrder/CaptureOrder stay inside trusted staging; the worker gets
// only its KTD3 projection. The factory captures the delta and decides credit.
// Only credits release dependents; a failure or blocker keeps them waiting.

const (
	v2ExecutionUnit   = "execution"
	v2ExecutionSchema = "esf/order/execution/state/v2"

	v2AttemptSchema  = "esf/order/attempt/v2"
	v2PacketSchema   = "esf/order/packet/v2"
	v2MaxFailureText = 512
)

// Attempt states. A settled attempt is terminal; a duplicate settlement is
// refused while a lost reply is recovered from the recorded receipt.
const (
	V2AttemptAdmitted  = "admitted"
	V2AttemptRunning   = "running"
	V2AttemptSucceeded = "succeeded"
	V2AttemptFailed    = "failed"
	V2AttemptBlocked   = "blocked"
	V2AttemptHeld      = "held"
	V2AttemptCancelled = "cancelled"
	V2AttemptResolved  = "resolved"
)

// Settlement outcomes. Only a change, sample or check credits its task.
const (
	V2OutcomeChange  = "change"
	V2OutcomeSample  = "sample"
	V2OutcomeCheck   = "check"
	V2OutcomeFailure = "failure"
	V2OutcomeBlocker = "blocker"
)

// v2FailureClasses is the closed set stored in progress records. Free text is
// never used as a class.
var v2FailureClasses = []string{
	"execution-failed", "stage-failed", "probe-failed", "malformed-output", "wrong-packet",
	"empty-patch", "out-of-scope", "missing-observation", "cleanup-unconfirmed",
	"product-check-failed", "stale-attempt", "cancelled",
}

// V2AttemptUsage is the measured cost of one attempt. Receipt is a digest of
// the signed meter measurement; the amount can never exceed the reservation.
type V2AttemptUsage struct {
	Micros  int64  `json:"micros"`
	Receipt string `json:"receipt,omitempty"`
}

// V2AttemptObservation is the verified execution evidence. A credited attempt
// needs a named phase, a receipt digest and confirmed cleanup.
type V2AttemptObservation struct {
	Receipt string   `json:"receipt,omitempty"`
	Phases  []string `json:"phases,omitempty"`
	Cleanup bool     `json:"cleanup"`
}

// V2SanitizedFailure is bounded progress content. It can change the next
// attempt's tactics and never carries private expectations or fixtures.
type V2SanitizedFailure struct {
	Class   string    `json:"class"`
	Detail  string    `json:"detail,omitempty"`
	Attempt int       `json:"attempt"`
	At      time.Time `json:"at"`
}

// V2AttemptBlocker is one named blocker. It opens exactly one question for the
// task; its resolution returns in a fresh attempt.
type V2AttemptBlocker struct {
	Question       string    `json:"question"`
	Options        []string  `json:"options,omitempty"`
	Recommendation string    `json:"recommendation,omitempty"`
	Attempt        string    `json:"attempt"`
	Opened         time.Time `json:"opened"`
	Resolution     string    `json:"resolution,omitempty"`
	Resolved       time.Time `json:"resolved,omitempty"`
}

// V2AttemptDispute renders the blocker as the decision subject an owner sees.
func (b V2AttemptBlocker) V2Dispute() V2DisputeSubject {
	return V2DisputeSubject{
		Question: b.Question, Options: slices.Clone(b.Options),
		Consequence:    "The task and every dependent wait until this is answered.",
		Recommendation: b.Recommendation,
	}
}

// V2Attempt is one durable admission. InputTree and Packet are bound only after
// trusted staging produced the projection.
type V2Attempt struct {
	Schema         string               `json:"schema"`
	ID             string               `json:"id"`
	Order          string               `json:"order"`
	Grant          string               `json:"grant"`
	ScopeDigest    string               `json:"scope_digest"`
	Task           string               `json:"task"`
	Kind           string               `json:"kind"`
	Repository     string               `json:"repository"`
	Base           string               `json:"base"`
	Generation     uint64               `json:"generation"`
	TaskGeneration uint64               `json:"task_generation"`
	Sequence       int                  `json:"sequence"`
	Lease          string               `json:"lease"`
	Cancel         string               `json:"cancel"`
	Admission      string               `json:"admission,omitempty"`
	Reads          []string             `json:"reads,omitempty"`
	Writes         []string             `json:"writes,omitempty"`
	InputTree      string               `json:"input_tree,omitempty"`
	Packet         string               `json:"packet,omitempty"`
	Status         string               `json:"status"`
	Blocker        *V2AttemptBlocker    `json:"blocker,omitempty"`
	Failure        string               `json:"failure,omitempty"`
	Delta          string               `json:"delta,omitempty"`
	OutputTree     string               `json:"output_tree,omitempty"`
	PatchSHA256    string               `json:"patch_sha256,omitempty"`
	Paths          []string             `json:"paths,omitempty"`
	Sample         string               `json:"sample,omitempty"`
	Usage          V2AttemptUsage       `json:"usage"`
	Observation    V2AttemptObservation `json:"observation"`
	ReservedMicros int64                `json:"reserved_micros"`
	Uncertain      bool                 `json:"uncertain,omitempty"`
	CancelReason   string               `json:"cancel_reason,omitempty"`
	Admitted       time.Time            `json:"admitted"`
	Started        time.Time            `json:"started,omitempty"`
	Settled        time.Time            `json:"settled,omitempty"`
}

// V2TaskOutput is one credited result. Only code tasks carry a patch; samples
// and checks carry their observation-backed typed effect.
type V2TaskOutput struct {
	Task        string               `json:"task"`
	Attempt     string               `json:"attempt"`
	Kind        string               `json:"kind"`
	Delta       string               `json:"delta,omitempty"`
	InputTree   string               `json:"input_tree,omitempty"`
	OutputTree  string               `json:"output_tree,omitempty"`
	PatchSHA256 string               `json:"patch_sha256,omitempty"`
	Paths       []string             `json:"paths,omitempty"`
	Packet      string               `json:"packet"`
	Observation V2AttemptObservation `json:"observation"`
}

// V2ExecutionSpend is the attempt ledger. Reservations are taken at admission
// and converted to settled spend exactly once.
type V2ExecutionSpend struct {
	AttemptReserved int64 `json:"attempt_reserved"`
	AttemptSettled  int64 `json:"attempt_settled"`
	EffectReserved  int64 `json:"effect_reserved"`
	EffectSettled   int64 `json:"effect_settled"`
	Attempts        int   `json:"attempts"`
	Repairs         int   `json:"repairs"`
	Effects         int   `json:"effects"`
}

// V2ExecutionState is the execution unit state.
type V2ExecutionState struct {
	Schema         string                          `json:"schema"`
	Order          string                          `json:"order"`
	Grant          string                          `json:"grant"`
	ScopeDigest    string                          `json:"scope_digest"`
	ScopeRevision  uint64                          `json:"scope_revision"`
	Generation     uint64                          `json:"generation"`
	NextSequence   int                             `json:"next_sequence"`
	Attempts       map[string]V2Attempt            `json:"attempts,omitempty"`
	Outputs        map[string]V2TaskOutput         `json:"outputs,omitempty"`
	Generations    map[string]uint64               `json:"generations,omitempty"`
	Failures       map[string][]V2SanitizedFailure `json:"failures,omitempty"`
	Guidance       map[string][]string             `json:"guidance,omitempty"`
	Samples        map[string]V2SampleRecord       `json:"samples,omitempty"`
	RetiredSamples []V2SampleRecord                `json:"retired_samples,omitempty"`
	Spend          V2ExecutionSpend                `json:"spend"`
}

func v2ExecutionState(order *V2Order) (V2ExecutionState, error) {
	state := V2ExecutionState{Schema: v2ExecutionSchema}
	if err := order.Unit(v2ExecutionUnit, &state); err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return V2ExecutionState{}, err
		}
	}
	if state.Schema != "" && state.Schema != v2ExecutionSchema {
		return V2ExecutionState{}, errors.New("unknown V2 execution state schema")
	}
	state.Schema = v2ExecutionSchema
	if state.Attempts == nil {
		state.Attempts = map[string]V2Attempt{}
	}
	if state.Outputs == nil {
		state.Outputs = map[string]V2TaskOutput{}
	}
	if state.Generations == nil {
		state.Generations = map[string]uint64{}
	}
	if state.Failures == nil {
		state.Failures = map[string][]V2SanitizedFailure{}
	}
	if state.Guidance == nil {
		state.Guidance = map[string][]string{}
	}
	if state.Samples == nil {
		state.Samples = map[string]V2SampleRecord{}
	}
	return state, nil
}

func (s V2ExecutionState) valid() error {
	if s.Schema != v2ExecutionSchema {
		return errors.New("invalid V2 execution state")
	}
	return nil
}

func (s V2ExecutionState) store(order *V2Order) error {
	if err := s.valid(); err != nil {
		return err
	}
	return order.PutUnit(v2ExecutionUnit, s)
}

// v2CurrentGrant returns the one unexpired grant for the current generation.
func v2CurrentGrant(order V2Order, now time.Time) (V2Grant, error) {
	var state V2DecisionState
	if err := order.Unit(v2DecisionUnit, &state); err != nil {
		return V2Grant{}, errors.New("V2 order has no decision state")
	}
	var grants []V2Grant
	for _, grant := range state.Grants {
		if grant.Order == order.ID && grant.Generation == order.Generation {
			grants = append(grants, grant)
		}
	}
	slices.SortFunc(grants, func(a, b V2Grant) int { return strings.Compare(a.ID, b.ID) })
	if len(grants) != 1 {
		return V2Grant{}, errors.New("V2 order needs exactly one current grant")
	}
	if !now.Before(grants[0].Expires) {
		return V2Grant{}, errors.New("V2 grant expired")
	}
	return grants[0], nil
}

// v2AttemptProposal returns the sealed frozen proposal the grant binds.
func v2AttemptProposal(order V2Order) (V2ProposalState, error) {
	var proposal V2ProposalState
	if err := order.Unit(v2ProposalUnit, &proposal); err != nil || proposal.Frozen.Digest == "" || !proposal.Frozen.Sealed() {
		return V2ProposalState{}, errors.New("V2 order has no sealed frozen proposal")
	}
	return proposal, nil
}

// v2RiskGrantOf derives the frozen scope's captured-path risk ceiling and its
// distinct eligible decision-making principals.
func v2RiskGrantOf(proposal V2ProposalState) (V2RiskGrant, error) {
	maxRisk := proposal.Frozen.MaxRisk
	if maxRisk == "" {
		maxRisk = proposal.Envelope.Risk.Max
	}
	if maxRisk == "" {
		return V2RiskGrant{}, errors.New("frozen scope has no risk ceiling")
	}
	seen := map[string]bool{}
	for _, people := range proposal.Frozen.Roles {
		for _, person := range people {
			if strings.TrimSpace(person) != "" {
				seen[person] = true
			}
		}
	}
	return V2RiskGrant{MaxRisk: maxRisk, Votes: len(seen)}, nil
}

func v2MinPositive(values ...int) int {
	result := 0
	for _, value := range values {
		if value > 0 && (result == 0 || value < result) {
			result = value
		}
	}
	return result
}

func v2MinMicros(values ...int64) int64 {
	result := int64(0)
	for _, value := range values {
		if value > 0 && (result == 0 || value < result) {
			result = value
		}
	}
	return result
}

// V2WorkerPacket is the complete worker input. It carries the approved reads
// and writes, the public examples and their public expectations, the resolved
// choices, prior corrections and sanitized failures. It never carries a private
// expected result, fixture, tool or trial input; those stay in trusted staging.
type V2WorkerPacket struct {
	Schema      string               `json:"schema"`
	Order       string               `json:"order"`
	Attempt     string               `json:"attempt"`
	Task        string               `json:"task"`
	Kind        string               `json:"kind"`
	Repository  string               `json:"repository"`
	Base        string               `json:"base"`
	Lease       string               `json:"lease"`
	Objective   string               `json:"objective"`
	Reads       []string             `json:"reads,omitempty"`
	Writes      []string             `json:"writes,omitempty"`
	Interfaces  map[string]string    `json:"interfaces,omitempty"`
	Checks      []V2WorkerCheck      `json:"checks,omitempty"`
	Choices     map[string]string    `json:"choices,omitempty"`
	Corrections []string             `json:"corrections,omitempty"`
	Failures    []V2SanitizedFailure `json:"failures,omitempty"`
	Guidance    []string             `json:"guidance,omitempty"`
	Artifacts   []string             `json:"artifacts,omitempty"`
	Limits      V2WorkerLimits       `json:"limits"`
	Digest      string               `json:"digest"`
}

// V2WorkerCheck is the public half of one bound check. Expected, Measure,
// FixtureDigest and ToolDigest stay private.
type V2WorkerCheck struct {
	ID             string            `json:"id"`
	Family         string            `json:"family"`
	Parameters     map[string]string `json:"parameters,omitempty"`
	PublicExpected string            `json:"public_expected"`
	Unit           string            `json:"unit,omitempty"`
}

// V2WorkerLimits is the remaining authority the worker can see. The phase
// budget is the approved scope's attempt or observation envelope.
type V2WorkerLimits struct {
	AttemptMicros   int64 `json:"attempt_micros"`
	RemainingMicros int64 `json:"remaining_micros"`
	Remaining       int   `json:"remaining_attempts"`
	Repairs         int   `json:"remaining_repairs"`
}

func (p *V2WorkerPacket) seal() {
	copy := *p
	copy.Digest = ""
	p.Digest = digestOf(copy)
}

// v2PrivateValues lists the values that must never reach a packet, a failure
// detail or a progress record. Public expectations are deliberately absent.
func v2PrivateValues(proposal V2ProposalState) []string {
	var values []string
	add := func(value string) {
		if len(value) < 8 {
			return
		}
		values = append(values, value)
		if hex := strings.TrimPrefix(value, "sha256:"); hex != value && len(hex) >= 8 {
			values = append(values, hex)
		}
	}
	for _, binding := range proposal.Frozen.Checks {
		add(binding.Expected)
		add(binding.FixtureDigest)
		add(binding.ToolDigest)
		add(binding.Measure)
	}
	slices.Sort(values)
	return slices.Compact(values)
}

// v2SanitizeFailure bounds and redacts a failure detail. Unknown classes fall
// back to a generic execution failure instead of becoming free text.
func v2SanitizeFailure(class, detail string, private []string) V2SanitizedFailure {
	if !slices.Contains(v2FailureClasses, class) {
		class = "execution-failed"
	}
	detail = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, detail)
	detail = strings.TrimSpace(detail)
	for _, secret := range private {
		if len(secret) >= 8 {
			detail = strings.ReplaceAll(detail, secret, "[redacted]")
		}
	}
	if len(detail) > v2MaxFailureText {
		detail = detail[:v2MaxFailureText]
	}
	return V2SanitizedFailure{Class: class, Detail: detail}
}

func (o V2AttemptObservation) validate() error {
	if !evidenceDigestShapePattern.MatchString(o.Receipt) || len(o.Phases) == 0 || len(o.Phases) > 8 {
		return errors.New("attempt observation is incomplete")
	}
	for _, phase := range o.Phases {
		if !slices.Contains([]string{"agent", "sample", "check", "capture"}, phase) {
			return errors.New("attempt observation names an unknown phase")
		}
	}
	if !o.Cleanup {
		return errors.New("attempt cleanup is unconfirmed")
	}
	return nil
}

// v2AttemptLimit is the per-effect reservation for one attempt kind.
func (d *V2Desk) v2AttemptLimit(kind string, env spec.V2Envelope) int64 {
	if kind == "code" {
		return v2MinMicros(d.policy.Limits.AttemptMicros, env.Limits.AttemptMicros)
	}
	return v2MinMicros(d.policy.Limits.VerificationMicros, env.Limits.VerificationMicros)
}

func v2AttemptKind(kind string) bool {
	return slices.Contains([]string{"code", "sample", "check", "readonly", "capture"}, kind)
}

// v2ReadyTasks selects tasks in stable graph order whose code ancestry and
// scheduling prerequisites are confirmed. A task with an open question, an
// uncertain attempt or an uncredited output waits.
func v2ReadyTasks(state V2ExecutionState, decisions V2DecisionState, graph []spec.V2Task, graphTasks map[string]spec.V2Task, scopeDigest string, scopeRevision, generation uint64) []spec.V2Task {
	var ready []spec.V2Task
	for _, task := range graph {
		if _, done := state.Outputs[task.ID]; done || !v2AttemptKind(task.Kind) {
			continue
		}
		if v2TaskPending(state, task.ID) {
			continue
		}
		if !v2PrerequisitesDone(state, decisions, graphTasks, task, scopeDigest, scopeRevision, generation) {
			continue
		}
		ready = append(ready, task)
	}
	return ready
}

// v2TaskPending reports an admitted, running, blocked or uncertain attempt.
func v2TaskPending(state V2ExecutionState, task string) bool {
	for _, attempt := range state.Attempts {
		if attempt.Task != task {
			continue
		}
		switch attempt.Status {
		case V2AttemptAdmitted, V2AttemptRunning, V2AttemptBlocked, V2AttemptHeld:
			return true
		}
		if attempt.Uncertain {
			return true
		}
	}
	return false
}

func v2PrerequisitesDone(state V2ExecutionState, decisions V2DecisionState, graphTasks map[string]spec.V2Task, task spec.V2Task, scopeDigest string, scopeRevision, generation uint64) bool {
	for _, dep := range task.Depends {
		if _, ok := state.Outputs[dep]; !ok {
			return false
		}
	}
	for _, prerequisite := range task.Prerequisites {
		if _, isTask := graphTasks[prerequisite]; isTask {
			if _, ok := state.Outputs[prerequisite]; !ok {
				return false
			}
			continue
		}
		if !v2CheckpointApproved(state, decisions, prerequisite, scopeDigest, scopeRevision, generation) {
			return false
		}
	}
	return true
}

// v2SameRepoAncestors returns the transitive inputs that live in the task's own
// repository: code ancestry (Depends) and confirmed task prerequisites (for
// example the service tree a sample is produced from). Cross-repository results
// cross only as approved interfaces and are never replayed as another
// repository's patch.
func v2SameRepoAncestors(graph []spec.V2Task, task spec.V2Task) []string {
	byID := make(map[string]spec.V2Task, len(graph))
	for _, item := range graph {
		byID[item.ID] = item
	}
	var ids []string
	seen := map[string]bool{}
	var walk func(string)
	walk = func(id string) {
		item, ok := byID[id]
		if !ok || seen[id] {
			return
		}
		seen[id] = true
		for _, dep := range item.Depends {
			walk(dep)
		}
		if item.Repository == task.Repository {
			ids = append(ids, id)
		}
	}
	seed := slices.Clone(task.Depends)
	for _, prerequisite := range task.Prerequisites {
		if _, ok := byID[prerequisite]; ok {
			seed = append(seed, prerequisite)
		}
	}
	for _, dep := range seed {
		walk(dep)
	}
	slices.Sort(ids)
	return ids
}

// v2DependencyDeltas returns the credited same-repository ancestor patches a
// task builds on.
func v2DependencyDeltas(graph []spec.V2Task, task spec.V2Task, state V2ExecutionState, load func(string) (repository.OrderDelta, error)) ([]repository.OrderDelta, error) {
	ids := v2SameRepoAncestors(graph, task)
	var deltas []repository.OrderDelta
	for _, id := range ids {
		output, ok := state.Outputs[id]
		if !ok || output.Delta == "" {
			continue
		}
		delta, err := load(output.Delta)
		if err != nil {
			return nil, err
		}
		deltas = append(deltas, delta)
	}
	return deltas, nil
}

// v2CumulativePaths unions every credited patch path, including both sides of a
// rename because CaptureOrder records the delete and the add.
func v2CumulativePaths(state V2ExecutionState, extra ...string) []string {
	var paths []string
	for _, output := range state.Outputs {
		paths = append(paths, output.Paths...)
	}
	paths = append(paths, extra...)
	return normalizedChangedPaths(paths)
}

func v2OutputDigest(output V2TaskOutput) string {
	return digestOf([]string{output.InputTree, output.OutputTree, output.PatchSHA256, output.Kind})
}

// v2SampleInputs binds a sample to every confirmed predecessor output it was
// produced from.
func v2SampleInputs(task spec.V2Task, state V2ExecutionState) map[string]string {
	inputs := map[string]string{}
	add := func(id string) {
		if output, ok := state.Outputs[id]; ok {
			inputs[id] = v2OutputDigest(output)
		}
	}
	for _, dep := range task.Depends {
		add(dep)
	}
	for _, prerequisite := range task.Prerequisites {
		add(prerequisite)
	}
	return inputs
}

func v2SampleFixture(frozen spec.V2Frozen, task spec.V2Task) string {
	for _, example := range frozen.Examples {
		if !slices.Contains(example.Tasks, task.ID) {
			continue
		}
		if binding, ok := frozen.Checks[example.ID]; ok && evidenceDigestShapePattern.MatchString(binding.FixtureDigest) {
			return binding.FixtureDigest
		}
	}
	return ""
}

func v2TaskCheckpoint(frozen spec.V2Frozen, task string) (spec.V2Checkpoint, bool) {
	for _, checkpoint := range frozen.Checkpoints {
		if slices.Contains(checkpoint.WaitsFor, task) {
			return checkpoint, true
		}
	}
	return spec.V2Checkpoint{}, false
}

func (d *V2Desk) v2AttemptPacket(order V2Order, state V2ExecutionState, attempt V2Attempt) (V2WorkerPacket, error) {
	proposal, err := v2AttemptProposal(order)
	if err != nil {
		return V2WorkerPacket{}, err
	}
	task, ok := findV2Task(proposal.Frozen.Tasks, attempt.Task)
	if !ok {
		return V2WorkerPacket{}, errors.New("V2 attempt names an unknown task")
	}
	packet := V2WorkerPacket{
		Schema: v2PacketSchema, Order: order.ID, Attempt: attempt.ID, Task: task.ID, Kind: task.Kind,
		Repository: task.Repository, Base: attempt.Base, Lease: attempt.Lease, Objective: task.Summary,
		Reads: slices.Clone(task.Reads), Writes: slices.Clone(task.Writes),
		Interfaces: map[string]string{}, Choices: map[string]string{},
		Corrections: []string{}, Failures: slices.Clone(state.Failures[task.ID]),
		Guidance: slices.Clone(state.Guidance[task.ID]), Artifacts: slices.Clone(task.Artifacts),
	}
	for name, version := range task.Requires {
		packet.Interfaces[name] = version
	}
	for name, version := range task.Provides {
		packet.Interfaces[name] = version
	}
	for _, example := range proposal.Frozen.Examples {
		if !slices.Contains(example.Tasks, task.ID) {
			continue
		}
		binding, ok := proposal.Frozen.Checks[example.ID]
		if !ok {
			continue
		}
		packet.Checks = append(packet.Checks, V2WorkerCheck{
			ID: example.ID, Family: binding.Family, Parameters: binding.Parameters,
			PublicExpected: binding.PublicExpected, Unit: binding.Unit,
		})
	}
	for name, choice := range proposal.Frozen.Choices {
		packet.Choices[name] = choice
	}
	var decisionState V2DecisionState
	_ = order.Unit(v2DecisionUnit, &decisionState)
	for _, correction := range decisionState.Corrections {
		text := strings.TrimSpace(correction.Text)
		if text == "" || len(text) > v2DecisionMaxCorrection {
			continue
		}
		packet.Corrections = append(packet.Corrections, text)
	}
	slices.Sort(packet.Corrections)
	limit := d.v2AttemptLimit(task.Kind, proposal.Envelope)
	if limit <= 0 {
		return V2WorkerPacket{}, errors.New("V2 attempt has no phase limit")
	}
	packet.Limits = V2WorkerLimits{
		AttemptMicros: limit,
		Remaining:     v2MinPositive(d.policy.Limits.MaxAttempts, proposal.Envelope.Limits.MaxAttempts) - state.Spend.Attempts - state.Spend.Effects,
		Repairs:       v2MinPositive(d.policy.Limits.Repairs, proposal.Envelope.Limits.Repairs) - state.Spend.Repairs,
	}
	budget, spent := proposal.Envelope.Budget.AttemptMicros, state.Spend.AttemptReserved+state.Spend.AttemptSettled
	if task.Kind != "code" {
		budget, spent = proposal.Envelope.Budget.VerificationMicros, state.Spend.EffectReserved+state.Spend.EffectSettled
	}
	if budget > 0 {
		packet.Limits.RemainingMicros = max(budget-spent, 0)
	}
	if packet.Limits.Remaining < 0 {
		packet.Limits.Remaining = 0
	}
	if packet.Limits.Repairs < 0 {
		packet.Limits.Repairs = 0
	}
	packet.seal()
	return packet, nil
}

func findV2Task(tasks []spec.V2Task, id string) (spec.V2Task, bool) {
	for _, task := range tasks {
		if task.ID == id {
			return task, true
		}
	}
	return spec.V2Task{}, false
}

// V2AdmitAttempts tries to reserve one attempt per ready task, in stable graph
// order, up to the approved parallel and spending limits. Admission is one
// durable transition: a retried event recovers the same attempt IDs. Blocked,
// uncertain and unsettled tasks are not admitted twice.
func (d *V2Desk) V2AdmitAttempts(id string, ev V2Event) ([]V2Attempt, error) {
	if err := ev.Validate(); err != nil {
		return nil, err
	}
	if ev.Project != d.policy.Project {
		return nil, errors.New("V2 attempt event names another project")
	}
	if order, _, err := d.Load(id); err == nil {
		if recorded, ok := order.Actions[ev.ID]; ok {
			if recorded.EventDigest != ev.Digest {
				return nil, errV2Conflict
			}
			return d.v2AdmittedAttempts(id, ev.ID)
		}
	}
	var added []string
	_, err := d.Update(id, ev, func(order *V2Order) (string, error) {
		if order.Stage != V2StageRunning || order.Hold != "" {
			return "", errors.New("V2 order is not admitting attempts")
		}
		proposal, err := v2AttemptProposal(*order)
		if err != nil {
			return "", err
		}
		if proposal.Frozen.Digest == "" {
			return "", errors.New("V2 order is not authorized for work")
		}
		grant, err := v2CurrentGrant(*order, d.Now())
		if err != nil {
			return "", err
		}
		if grant.ScopeDigest != proposal.Frozen.Digest || grant.PolicyDigest != digestOf(d.policy) {
			return "", errors.New("V2 grant no longer matches the authorized scope")
		}
		var state V2ExecutionState
		if order.Unit(v2ExecutionUnit, &state) != nil {
			state = V2ExecutionState{Schema: v2ExecutionSchema}
		}
		if state.Schema != "" && state.Schema != v2ExecutionSchema {
			return "", errors.New("unknown V2 execution state schema")
		}
		state.Schema = v2ExecutionSchema
		if state.Schema == v2ExecutionSchema && state.Generation != order.Generation {
			// A new grant generation starts a fresh execution record; older
			// attempts are no longer current and cannot settle.
			state = V2ExecutionState{Schema: v2ExecutionSchema}
		}
		if state.Attempts == nil {
			state.Attempts = map[string]V2Attempt{}
		}
		if state.Outputs == nil {
			state.Outputs = map[string]V2TaskOutput{}
		}
		if state.Generations == nil {
			state.Generations = map[string]uint64{}
		}
		if state.Failures == nil {
			state.Failures = map[string][]V2SanitizedFailure{}
		}
		if state.Guidance == nil {
			state.Guidance = map[string][]string{}
		}
		if state.Samples == nil {
			state.Samples = map[string]V2SampleRecord{}
		}
		var decisions V2DecisionState
		_ = order.Unit(v2DecisionUnit, &decisions)
		decisions.init()

		parallel := v2MinPositive(d.policy.Limits.Parallel, proposal.Envelope.Limits.Parallel)
		if parallel <= 0 {
			parallel = 1
		}
		active := 0
		for _, attempt := range state.Attempts {
			if attempt.Generation == order.Generation && (attempt.Status == V2AttemptAdmitted || attempt.Status == V2AttemptRunning) {
				active++
			}
		}
		slots := parallel - active
		if slots <= 0 {
			return "", errors.New("V2 parallel limit is saturated")
		}
		maxAttempts := v2MinPositive(d.policy.Limits.MaxAttempts, proposal.Envelope.Limits.MaxAttempts)
		maxRepairs := v2MinPositive(d.policy.Limits.Repairs, proposal.Envelope.Limits.Repairs)
		var ready []spec.V2Task
		repairs := map[string]bool{}
		for _, task := range v2ReadyTasks(state, decisions, proposal.Frozen.Tasks, v2TaskIndex(proposal.Frozen.Tasks), proposal.Frozen.Digest, grant.ScopeRevision, order.Generation) {
			if len(ready) >= slots {
				break
			}
			if maxAttempts > 0 && state.Spend.Attempts+state.Spend.Effects >= maxAttempts {
				return "", errors.New("V2 attempt limit is exhausted")
			}
			repair := v2TaskNeedsRepair(state, task.ID)
			if repair && maxRepairs > 0 && state.Spend.Repairs >= maxRepairs {
				continue
			}
			limit := d.v2AttemptLimit(task.Kind, proposal.Envelope)
			if limit <= 0 {
				continue
			}
			if task.Kind == "code" {
				committed := state.Spend.AttemptReserved + state.Spend.AttemptSettled + limit
				budget := proposal.Envelope.Budget.AttemptMicros
				if budget > 0 && committed > budget {
					continue
				}
				if max := d.policy.Limits.MaxCostMicros; max > 0 && state.Spend.AttemptReserved+state.Spend.AttemptSettled+state.Spend.EffectReserved+state.Spend.EffectSettled+limit > max {
					continue
				}
			} else {
				committed := state.Spend.EffectReserved + state.Spend.EffectSettled + limit
				budget := proposal.Envelope.Budget.VerificationMicros
				if budget > 0 && committed > budget {
					continue
				}
			}
			if repair {
				repairs[task.ID] = true
			}
			ready = append(ready, task)
		}
		if len(ready) == 0 {
			return "", errors.New("no V2 task is ready to start")
		}
		state.Order, state.Grant, state.ScopeDigest = order.ID, grant.ID, proposal.Frozen.Digest
		state.ScopeRevision = grant.ScopeRevision
		state.Generation = order.Generation
		for _, task := range ready {
			repository, enrolled := d.policy.Repositories[task.Repository]
			base := repository.Base
			if !enrolled || !pinnedOrderRevision.MatchString(base) {
				return "", errors.New("V2 task repository is not pinned")
			}
			if approved := proposal.Envelope.Repositories[task.Repository].Base; approved != base {
				return "", errors.New("V2 task repository differs from the approved base")
			}
			state.NextSequence++
			taskGeneration := state.Generations[task.ID]
			if taskGeneration == 0 {
				taskGeneration = 1
			}
			id, lease, cancel := v2AttemptTokens(order.ID, grant.ID, proposal.Frozen.Digest, task.ID, order.Generation, taskGeneration, state.NextSequence)
			limit := d.v2AttemptLimit(task.Kind, proposal.Envelope)
			attempt := V2Attempt{
				Schema: v2AttemptSchema, ID: id, Order: order.ID, Grant: grant.ID,
				ScopeDigest: proposal.Frozen.Digest, Task: task.ID, Kind: task.Kind,
				Repository: task.Repository, Base: base,
				Generation: order.Generation, TaskGeneration: taskGeneration, Sequence: state.NextSequence,
				Lease: lease, Cancel: cancel, Admission: ev.ID,
				Reads: slices.Clone(task.Reads), Writes: slices.Clone(task.Writes),
				Status: V2AttemptAdmitted, ReservedMicros: limit, Admitted: d.Now(),
			}
			state.Attempts[id] = attempt
			state.Spend.Attempts++
			if task.Kind == "code" {
				state.Spend.AttemptReserved += limit
			} else {
				state.Spend.Effects++
				state.Spend.EffectReserved += limit
			}
			if repairs[task.ID] {
				state.Spend.Repairs++
			}
			added = append(added, id)
		}
		return fmt.Sprintf("admitted:%d", len(added)), state.store(order)
	})
	if err != nil {
		return nil, err
	}
	return d.v2AdmittedAttempts(id, ev.ID)
}

func (d *V2Desk) v2AdmittedAttempts(id, admission string) ([]V2Attempt, error) {
	order, _, err := d.Load(id)
	if err != nil {
		return nil, err
	}
	state, err := v2ExecutionState(&order)
	if err != nil {
		return nil, err
	}
	var attempts []V2Attempt
	for _, attempt := range state.Attempts {
		if attempt.Admission == admission {
			attempts = append(attempts, attempt)
		}
	}
	slices.SortFunc(attempts, func(a, b V2Attempt) int { return a.Sequence - b.Sequence })
	if len(attempts) == 0 {
		return nil, errors.New("V2 admission recorded no attempts")
	}
	return attempts, nil
}

func v2TaskIndex(tasks []spec.V2Task) map[string]spec.V2Task {
	index := make(map[string]spec.V2Task, len(tasks))
	for _, task := range tasks {
		index[task.ID] = task
	}
	return index
}

func v2TaskNeedsRepair(state V2ExecutionState, task string) bool {
	var last *V2Attempt
	for id := range state.Attempts {
		attempt := state.Attempts[id]
		if attempt.Task != task {
			continue
		}
		if last == nil || attempt.Sequence > last.Sequence {
			copied := attempt
			last = &copied
		}
	}
	return last != nil && (last.Status == V2AttemptFailed || last.Status == V2AttemptResolved)
}

func v2AttemptTokens(order, grant, scopeDigest, task string, generation, taskGeneration uint64, sequence int) (id, lease, cancel string) {
	seed := strings.Join([]string{
		"esf/order/attempt/v2", order, grant, scopeDigest, task,
		fmt.Sprintf("%d/%d/%d", generation, taskGeneration, sequence),
	}, "\x00")
	return v2DecisionIDs("a2-", seed), digestOf([]string{seed, "lease"}), v2DecisionIDs("c2-", seed+"\x00cancel")
}

// ── trusted staging and execution seam ──────────────────────────────────────

// V2StageRequest asks trusted staging to materialize one attempt's KTD3
// projection: the pinned base plus the credited same-repository ancestors.
type V2StageRequest struct {
	Order, Attempt, Task, Repository, Base string
	Reads, Writes                          []string
	Dependencies                           []repository.OrderDelta
}

// V2StageResult is the staged base. Only trusted code may hand its directory to
// an executor; the worker packet does not name it.
type V2StageResult struct {
	Directory string
	InputTree string
	Allowed   []string
	Staged    repository.OrderDelta
}

// V2Stager keeps StageOrder/CaptureOrder inside trusted staging. Implementations
// run in a prepared staging guest; tests use a local Git peer.
type V2Stager interface {
	V2Stage(ctx context.Context, req V2StageRequest) (V2StageResult, error)
	V2Apply(ctx context.Context, staged V2StageResult, patch []byte) (repository.OrderDelta, error)
	V2Cleanup(ctx context.Context, staged V2StageResult) error
}

// V2SandboxStager stages and recaptures inside one prepared repository clone.
type V2SandboxStager struct {
	Sandbox   sandbox.Sandbox
	Directory string
}

func (s V2SandboxStager) V2Stage(ctx context.Context, req V2StageRequest) (V2StageResult, error) {
	if s.Sandbox == nil || s.Directory == "" {
		return V2StageResult{}, errors.New("V2 staging is not configured")
	}
	delta, err := repository.StageOrder(ctx, s.Sandbox, s.Directory, req.Base, req.Dependencies)
	if err != nil {
		return V2StageResult{}, err
	}
	if delta.OutputTree == "" || delta.ConfigSHA256 == "" {
		return V2StageResult{}, errors.New("V2 staging returned no proof")
	}
	return V2StageResult{Directory: s.Directory, InputTree: delta.OutputTree, Allowed: slices.Clone(req.Writes), Staged: delta}, nil
}

func (s V2SandboxStager) V2Apply(ctx context.Context, staged V2StageResult, patch []byte) (repository.OrderDelta, error) {
	base := repository.OrderDelta{OutputTree: staged.InputTree, ConfigSHA256: staged.Staged.ConfigSHA256}
	return repository.ApplyOrderPatch(ctx, s.Sandbox, staged.Directory, base, patch, staged.Allowed)
}

func (s V2SandboxStager) V2Cleanup(context.Context, V2StageResult) error { return nil }

// V2AttemptExecution is what a trusted executor receives. It contains the
// worker packet and, for a sample task, the private probe request. Neither is
// visible to the worker process.
type V2AttemptExecution struct {
	Attempt   V2Attempt
	Packet    V2WorkerPacket
	Directory string
	Sample    *V2SampleProbeRequest
}

// V2AttemptResult is one executor outcome. The factory derives the capture
// itself; Patch is only a proposal replayed in trusted staging.
type V2AttemptResult struct {
	Attempt       string
	Outcome       string
	Packet        string
	Patch         []byte
	Capture       *repository.OrderDelta
	Sample        *V2SampleProbeResult
	Blocker       *V2AttemptBlocker
	Failure       string
	FailureDetail string
	Observation   V2AttemptObservation
	Usage         V2AttemptUsage
}

// V2AttemptExecutor runs the installed harness in trusted staging and returns
// only a bounded outcome. It cannot write the journal.
type V2AttemptExecutor interface {
	V2Execute(ctx context.Context, req V2AttemptExecution) (V2AttemptResult, error)
}

// V2AttemptSettlement reports exactly what one settlement changed.
type V2AttemptSettlement struct {
	Order    string            `json:"order"`
	Attempt  string            `json:"attempt"`
	Task     string            `json:"task"`
	Status   string            `json:"status"`
	Outcome  string            `json:"outcome"`
	Credited bool              `json:"credited"`
	Hold     string            `json:"hold,omitempty"`
	Question *V2AttemptBlocker `json:"question,omitempty"`
	Usage    V2AttemptUsage    `json:"usage"`
	Receipt  V2Receipt         `json:"receipt"`
	Replayed bool              `json:"replayed,omitempty"`
}

const v2NoUsageReceipt = "sha256:0000000000000000000000000000000000000000000000000000000000000000"

// V2RunAttempt claims one admitted attempt, stages its projection, binds the
// packet, runs the executor and settles the trusted recapture. A worker's own
// workspace is never evidence.
func (d *V2Desk) V2RunAttempt(ctx context.Context, id, attemptID string, stager V2Stager, executor V2AttemptExecutor) (V2AttemptSettlement, error) {
	if stager == nil || executor == nil {
		return V2AttemptSettlement{}, errors.New("V2 attempt runner is incomplete")
	}
	attempt, err := d.v2ClaimAttempt(id, attemptID)
	if err != nil {
		return V2AttemptSettlement{}, err
	}
	order, _, err := d.Load(id)
	if err != nil {
		return V2AttemptSettlement{}, err
	}
	proposal, err := v2AttemptProposal(order)
	if err != nil {
		return V2AttemptSettlement{}, err
	}
	task, ok := findV2Task(proposal.Frozen.Tasks, attempt.Task)
	if !ok {
		return V2AttemptSettlement{}, errors.New("V2 attempt names an unknown task")
	}
	state, err := v2ExecutionState(&order)
	if err != nil {
		return V2AttemptSettlement{}, err
	}
	dependencies, err := v2DependencyDeltas(proposal.Frozen.Tasks, task, state, d.v2DeltaBlob)
	if err != nil {
		return V2AttemptSettlement{}, err
	}
	settleFailure := func(class, detail string) (V2AttemptSettlement, error) {
		return d.V2SettleAttempt(id, d.v2InternalEvent("settle", attemptID, map[string]string{"attempt": attemptID}), V2AttemptResult{
			Attempt: attemptID, Outcome: V2OutcomeFailure, Failure: class, FailureDetail: detail,
			Observation: V2AttemptObservation{Receipt: digestOfBytes([]byte("attempt-failed")), Phases: []string{"agent"}, Cleanup: true},
			Usage:       V2AttemptUsage{Micros: 0, Receipt: v2NoUsageReceipt},
		})
	}
	staged, err := stager.V2Stage(ctx, V2StageRequest{
		Order: id, Attempt: attempt.ID, Task: task.ID, Repository: task.Repository,
		Base: attempt.Base, Reads: attempt.Reads, Writes: attempt.Writes, Dependencies: dependencies,
	})
	if err != nil {
		return settleFailure("stage-failed", "")
	}
	cleanup := func(staged V2StageResult) bool {
		return stager.V2Cleanup(ctx, staged) == nil
	}
	attempt, packet, err := d.v2BindPacket(id, attemptID, staged.InputTree)
	if err != nil {
		_ = cleanup(staged)
		return V2AttemptSettlement{}, err
	}
	// Reload the state that now carries the bound input tree. The packet bytes
	// come from the binding transition, not a second derivation: a concurrent
	// sibling settlement may change remaining limits between the two.
	order, _, err = d.Load(id)
	if err != nil {
		_ = cleanup(staged)
		return V2AttemptSettlement{}, err
	}
	state, err = v2ExecutionState(&order)
	if err != nil {
		_ = cleanup(staged)
		return V2AttemptSettlement{}, err
	}
	execution := V2AttemptExecution{Attempt: attempt, Packet: packet, Directory: staged.Directory}
	if task.Kind == "sample" {
		request, requestErr := d.v2TaskSampleRequest(order, proposal, task, attempt, state)
		if requestErr != nil {
			_ = cleanup(staged)
			return settleFailure("probe-failed", "")
		}
		execution.Sample = &request
	}
	result, err := executor.V2Execute(ctx, execution)
	if err != nil {
		_ = cleanup(staged)
		return settleFailure("execution-failed", "")
	}
	if !cleanup(staged) {
		result.Observation.Cleanup = false
	}
	result.Attempt = attemptID
	if result.Packet == "" && (result.Outcome == V2OutcomeChange || result.Outcome == V2OutcomeSample || result.Outcome == V2OutcomeCheck) {
		result.Packet = packet.Digest
	}
	if result.Outcome == V2OutcomeChange || result.Outcome == V2OutcomeSample || result.Outcome == V2OutcomeCheck {
		switch {
		case task.Kind == "code" && result.Outcome == V2OutcomeChange:
			if len(result.Patch) == 0 {
				return settleFailure("empty-patch", "")
			}
			capture, captureErr := stager.V2Apply(ctx, staged, result.Patch)
			if captureErr != nil {
				class, _ := v2DeltaFailure(captureErr)
				return settleFailure(class, "")
			}
			capture.ItemID, capture.DependsOn, capture.AllowedPaths = task.ID, v2SameRepoAncestors(proposal.Frozen.Tasks, task), slices.Clone(task.Writes)
			result.Capture = &capture
		case task.Kind == "sample" && result.Outcome == V2OutcomeSample:
			if result.Sample == nil {
				return settleFailure("probe-failed", "")
			}
		case task.Kind == "check" || task.Kind == "readonly" || task.Kind == "capture":
			if result.Outcome != V2OutcomeCheck {
				return settleFailure("malformed-output", "")
			}
		default:
			return settleFailure("malformed-output", "")
		}
	}
	receiptEvent := d.v2InternalEvent("settle", attemptID, map[string]string{"attempt": attemptID})
	return d.V2SettleAttempt(id, receiptEvent, result)
}

// v2ClaimAttempt moves one admitted attempt to running exactly once.
func (d *V2Desk) v2ClaimAttempt(id, attemptID string) (V2Attempt, error) {
	event, err := d.v2InternalEventE("claim", attemptID, map[string]string{"attempt": attemptID})
	if err != nil {
		return V2Attempt{}, err
	}
	var claimed V2Attempt
	_, err = d.Update(id, event, func(order *V2Order) (string, error) {
		state, err := v2ExecutionState(order)
		if err != nil {
			return "", err
		}
		attempt, ok := state.Attempts[attemptID]
		if !ok {
			return "", errors.New("unknown V2 attempt")
		}
		if attempt.Status != V2AttemptAdmitted {
			return "", errors.New("V2 attempt is already claimed or settled")
		}
		if err = d.v2ValidateAttemptAuthority(*order, attempt); err != nil {
			return "", err
		}
		attempt.Status, attempt.Started = V2AttemptRunning, d.Now()
		state.Attempts[attemptID] = attempt
		claimed = attempt
		return "claimed", state.store(order)
	})
	if err != nil {
		return V2Attempt{}, err
	}
	return claimed, nil
}

// v2BindPacket records the staged input tree and the bound packet digest before
// the worker runs. A retried bind is idempotent.
func (d *V2Desk) v2BindPacket(id, attemptID, inputTree string) (V2Attempt, V2WorkerPacket, error) {
	event, err := d.v2InternalEventE("packet", attemptID, map[string]string{"attempt": attemptID, "input_tree": inputTree})
	if err != nil {
		return V2Attempt{}, V2WorkerPacket{}, err
	}
	var bound V2Attempt
	var boundPacket V2WorkerPacket
	_, err = d.Update(id, event, func(order *V2Order) (string, error) {
		state, err := v2ExecutionState(order)
		if err != nil {
			return "", err
		}
		attempt, ok := state.Attempts[attemptID]
		if !ok || attempt.Status != V2AttemptRunning {
			return "", errors.New("V2 attempt is not running")
		}
		if attempt.InputTree != "" && attempt.InputTree != inputTree {
			return "", errors.New("V2 attempt already bound another staged base")
		}
		if _, err := v2AttemptProposal(*order); err != nil {
			return "", err
		}
		attempt.InputTree = inputTree
		packet, err := d.v2AttemptPacket(*order, state, attempt)
		if err != nil {
			return "", err
		}
		attempt.Packet = packet.Digest
		state.Attempts[attemptID] = attempt
		bound, boundPacket = attempt, packet
		return "packet-bound", state.store(order)
	})
	if err != nil {
		return V2Attempt{}, V2WorkerPacket{}, err
	}
	return bound, boundPacket, nil
}

func (d *V2Desk) v2InternalEvent(action, seed string, payload any) V2Event {
	event, _ := d.v2InternalEventE(action, seed, payload)
	return event
}

func (d *V2Desk) v2InternalEventE(action, seed string, payload any) (V2Event, error) {
	event, err := NewV2Event(action, "coordinator", d.policy.Project, d.Now(), payload)
	if err != nil {
		return V2Event{}, err
	}
	if err = event.WithEventID(v2DecisionIDs("i2-", action+"\x00"+seed)); err != nil {
		return V2Event{}, err
	}
	return event, nil
}

func (d *V2Desk) v2ValidateAttemptAuthority(order V2Order, attempt V2Attempt) error {
	if attempt.Generation != order.Generation {
		return errors.New("stale V2 attempt generation")
	}
	if order.Stage != V2StageRunning || order.Hold != "" {
		return errors.New("V2 order is not running the attempt")
	}
	proposal, err := v2AttemptProposal(order)
	if err != nil {
		return err
	}
	if attempt.ScopeDigest != proposal.Frozen.Digest {
		return errors.New("V2 attempt names another scope")
	}
	grant, err := v2CurrentGrant(order, d.Now())
	if err != nil {
		return err
	}
	if grant.ID != attempt.Grant || grant.ScopeDigest != attempt.ScopeDigest || grant.Generation != attempt.Generation {
		return errors.New("V2 attempt lease is stale")
	}
	if grant.PolicyDigest != digestOf(d.policy) {
		return errors.New("V2 attempt policy changed")
	}
	return nil
}

func (d *V2Desk) v2DeltaBlob(hash string) (repository.OrderDelta, error) {
	var delta repository.OrderDelta
	raw, err := d.Blob(hash)
	if err != nil {
		return delta, err
	}
	if err = decodeOrder(raw, &delta); err != nil {
		return delta, err
	}
	return delta, nil
}

// V2TaskDelta returns one credited task's captured delta for assembly. U11 uses
// this seam instead of V1 work order types.
func (d *V2Desk) V2TaskDelta(id, taskID string) (repository.OrderDelta, error) {
	order, _, err := d.Load(id)
	if err != nil {
		return repository.OrderDelta{}, err
	}
	state, err := v2ExecutionState(&order)
	if err != nil {
		return repository.OrderDelta{}, err
	}
	output, ok := state.Outputs[taskID]
	if !ok || output.Delta == "" {
		return repository.OrderDelta{}, errors.New("V2 task has no credited delta")
	}
	return d.v2DeltaBlob(output.Delta)
}

// V2AttemptDelta returns one attempt's captured delta by digest.
func (d *V2Desk) V2AttemptDelta(id, attemptID string) (repository.OrderDelta, error) {
	order, _, err := d.Load(id)
	if err != nil {
		return repository.OrderDelta{}, err
	}
	state, err := v2ExecutionState(&order)
	if err != nil {
		return repository.OrderDelta{}, err
	}
	attempt, ok := state.Attempts[attemptID]
	if !ok || attempt.Delta == "" {
		return repository.OrderDelta{}, errors.New("V2 attempt has no credited delta")
	}
	return d.v2DeltaBlob(attempt.Delta)
}

func v2DeltaFailure(err error) (string, string) {
	var rejection repository.OrderRejection
	if errors.As(err, &rejection) {
		switch rejection {
		case repository.OrderRejectEmpty:
			return "empty-patch", ""
		case repository.OrderRejectScope:
			return "out-of-scope", ""
		case repository.OrderRejectMalformed:
			return "malformed-output", ""
		}
	}
	return "execution-failed", ""
}

// ── settlement ──────────────────────────────────────────────────────────────

// V2SettleAttempt books one terminal attempt result exactly once. A credited
// change needs its bound packet, a nonempty allowed recapture, observations and
// confirmed cleanup; a failure owns sanitized guidance; a blocker opens exactly
// one question. Captured-path risk is decided on the cumulative change before
// credit, independently of any product check.
func (d *V2Desk) V2SettleAttempt(id string, ev V2Event, result V2AttemptResult) (V2AttemptSettlement, error) {
	if err := ev.Validate(); err != nil {
		return V2AttemptSettlement{}, err
	}
	if ev.Project != d.policy.Project {
		return V2AttemptSettlement{}, errors.New("V2 settlement event names another project")
	}
	order, _, err := d.Load(id)
	if err != nil {
		return V2AttemptSettlement{}, err
	}
	if recorded, ok := order.Actions[ev.ID]; ok {
		if recorded.EventDigest != ev.Digest {
			return V2AttemptSettlement{}, errV2Conflict
		}
		return d.v2RecordedSettlement(id, result.Attempt, recorded)
	}
	deltaHash := ""
	if result.Capture != nil {
		raw, err := json.Marshal(result.Capture)
		if err != nil {
			return V2AttemptSettlement{}, err
		}
		deltaHash, err = d.StoreBlob(raw)
		if err != nil {
			return V2AttemptSettlement{}, err
		}
	}
	var settlement V2AttemptSettlement
	_, err = d.Update(id, ev, func(order *V2Order) (string, error) {
		state, err := v2ExecutionState(order)
		if err != nil {
			return "", err
		}
		proposal, err := v2AttemptProposal(*order)
		if err != nil {
			return "", err
		}
		attempt, ok := state.Attempts[result.Attempt]
		if !ok {
			return "", errors.New("unknown V2 attempt")
		}
		if err = d.v2ValidateAttemptAuthority(*order, attempt); err != nil {
			return "", err
		}
		if current := state.Generations[attempt.Task]; current != 0 && current != attempt.TaskGeneration {
			return "", errors.New("stale V2 task generation")
		}
		if attempt.Status != V2AttemptRunning && attempt.Status != V2AttemptAdmitted {
			return "", errors.New("V2 attempt is already settled")
		}
		task, ok := findV2Task(proposal.Frozen.Tasks, attempt.Task)
		if !ok {
			return "", errors.New("V2 attempt names an unknown task")
		}
		if result.Attempt != "" && result.Attempt != attempt.ID {
			return "", errors.New("V2 settlement names another attempt")
		}
		if result.Usage.Micros < 0 || result.Usage.Micros > attempt.ReservedMicros {
			return "", errors.New("V2 attempt usage is outside its reservation")
		}
		if result.Usage.Micros > 0 && !evidenceDigestShapePattern.MatchString(result.Usage.Receipt) {
			return "", errors.New("V2 attempt usage has no measurement")
		}
		settlement = V2AttemptSettlement{
			Order: order.ID, Attempt: attempt.ID, Task: attempt.Task, Status: attempt.Status,
			Outcome: result.Outcome, Usage: result.Usage,
		}
		now := d.Now()
		settleSpend := func() {
			if attempt.Kind == "code" {
				state.Spend.AttemptReserved = max(state.Spend.AttemptReserved-attempt.ReservedMicros, 0)
				state.Spend.AttemptSettled += result.Usage.Micros
			} else {
				state.Spend.EffectReserved = max(state.Spend.EffectReserved-attempt.ReservedMicros, 0)
				state.Spend.EffectSettled += result.Usage.Micros
			}
			attempt.Usage = result.Usage
			attempt.Observation = result.Observation
			attempt.Settled = now
		}
		switch result.Outcome {
		case V2OutcomeFailure, V2OutcomeBlocker:
			settleSpend()
			if result.Outcome == V2OutcomeBlocker {
				blocker, blockerErr := v2ValidateBlocker(result.Blocker, attempt, now)
				if blockerErr != nil {
					return "", blockerErr
				}
				for _, prior := range state.Attempts {
					if prior.Task == attempt.Task && prior.Status == V2AttemptBlocked && prior.ID != attempt.ID {
						return "", errors.New("V2 task already has one open question")
					}
				}
				attempt.Blocker = blocker
				attempt.Status = V2AttemptBlocked
				settlement.Status, settlement.Question = attempt.Status, blocker
			} else {
				failure := v2SanitizeFailure(result.Failure, result.FailureDetail, v2PrivateValues(proposal))
				if result.Failure == "" {
					failure.Class = "execution-failed"
				}
				failure.Attempt, failure.At = attempt.Sequence, now
				state.Failures[task.ID] = append(state.Failures[task.ID], failure)
				if len(state.Failures[task.ID]) > 8 {
					state.Failures[task.ID] = state.Failures[task.ID][len(state.Failures[task.ID])-8:]
				}
				attempt.Failure = failure.Class
				attempt.Status = V2AttemptFailed
				settlement.Status = attempt.Status
			}
			state.Attempts[attempt.ID] = attempt
			return "settled:" + attempt.Status, state.store(order)
		case V2OutcomeChange, V2OutcomeSample, V2OutcomeCheck:
			if err = result.Observation.validate(); err != nil {
				return "", err
			}
			if result.Packet == "" {
				result.Packet = attempt.Packet
			}
			if attempt.Packet == "" || result.Packet != attempt.Packet {
				return "", errors.New("V2 worker result does not match its bound packet")
			}
			if task.Kind == "code" && result.Outcome != V2OutcomeChange {
				return "", errors.New("a code task cannot credit a typed observation")
			}
			if task.Kind != "code" && result.Outcome == V2OutcomeChange {
				return "", errors.New("an observation task cannot credit a patch")
			}
			var capture repository.OrderDelta
			if task.Kind == "code" {
				if result.Capture == nil {
					return "", errors.New("V2 credited change has no captured delta")
				}
				capture = *result.Capture
				if err = v2ValidateCapture(task, v2SameRepoAncestors(proposal.Frozen.Tasks, task), attempt, capture); err != nil {
					return "", err
				}
			}
			cumulative := v2CumulativePaths(state, capture.Paths...)
			if task.Kind == "code" || len(cumulative) > 0 {
				riskGrant, grantErr := v2RiskGrantOf(proposal)
				if grantErr != nil {
					return "", grantErr
				}
				risk := V2EvaluateCapturedRisk(d.cfg.RiskPolicySnapshot(d.policy.RiskPolicy), d.policy.WorkType, d.policy.Project, d.policy.Environment, cumulative, riskGrant)
				if !risk.Admitted {
					settleSpend()
					attempt.Status = V2AttemptHeld
					attempt.Uncertain = true
					attempt.Failure = "risk-hold"
					state.Attempts[attempt.ID] = attempt
					if err = order.Transition(V2StageHeld, "captured-path risk hold", ev); err != nil {
						return "", err
					}
					order.Hold = "risk:" + digestOf(risk.Decision)
					settlement.Status, settlement.Hold = attempt.Status, order.Hold
					settlement.Outcome = "held"
					return "held", state.store(order)
				}
			}
			var decisions V2DecisionState
			_ = order.Unit(v2DecisionUnit, &decisions)
			decisions.init()
			output := V2TaskOutput{Task: task.ID, Attempt: attempt.ID, Kind: task.Kind, Packet: attempt.Packet, Observation: result.Observation}
			if task.Kind == "code" {
				if capture.InputTree != attempt.InputTree {
					return "", errors.New("captured delta does not replay against the staged base")
				}
				output.Delta, output.InputTree, output.OutputTree = deltaHash, capture.InputTree, capture.OutputTree
				output.PatchSHA256, output.Paths = capture.PatchSHA256, slices.Clone(capture.Paths)
				attempt.Delta, attempt.OutputTree, attempt.PatchSHA256 = deltaHash, capture.OutputTree, capture.PatchSHA256
				attempt.Paths = slices.Clone(capture.Paths)
			}
			if task.Kind == "sample" {
				record, sampleErr := d.v2CreditSample(*order, proposal, state, attempt, task, result, now)
				if sampleErr != nil {
					return "", sampleErr
				}
				state.Samples[record.Checkpoint] = record
				attempt.Sample = record.Checkpoint
				output.Packet = attempt.Packet
			}
			attempt.Status = V2AttemptSucceeded
			settleSpend()
			state.Attempts[attempt.ID] = attempt
			state.Outputs[task.ID] = output
			if retired := v2RetireStaleSamples(&state, &decisions, now); len(retired) > 0 {
				if err = v2SettleHold(order, &decisions, ev, "stale sample retired"); err != nil {
					return "", err
				}
				if err = order.PutUnit(v2DecisionUnit, decisions); err != nil {
					return "", err
				}
			}
			settlement.Status, settlement.Credited = V2AttemptSucceeded, true
			return "credited:" + task.ID, state.store(order)
		default:
			return "", errors.New("unknown V2 attempt outcome")
		}
	})
	if err != nil {
		return settlement, err
	}
	settlement.Receipt = V2Receipt{}
	if order, _, loadErr := d.Load(id); loadErr == nil {
		if receipt, ok := order.Actions[ev.ID]; ok {
			settlement.Receipt = receipt
		}
	}
	return settlement, nil
}

func v2ValidateBlocker(blocker *V2AttemptBlocker, attempt V2Attempt, now time.Time) (*V2AttemptBlocker, error) {
	if blocker == nil {
		return nil, errors.New("V2 blocker names no question")
	}
	question := strings.TrimSpace(blocker.Question)
	if question == "" || len(question) > 2048 {
		return nil, errors.New("V2 blocker question is empty or oversized")
	}
	copied := *blocker
	copied.Question, copied.Attempt, copied.Opened = question, attempt.ID, now
	copied.Options = slices.Clone(blocker.Options)
	if len(copied.Options) > 8 {
		return nil, errors.New("V2 blocker names too many alternatives")
	}
	slices.Sort(copied.Options)
	if len(copied.Recommendation) > 2048 {
		return nil, errors.New("V2 blocker recommendation is oversized")
	}
	return &copied, nil
}

func v2ValidateCapture(task spec.V2Task, ancestors []string, attempt V2Attempt, delta repository.OrderDelta) error {
	if delta.ItemID != task.ID || !slices.Equal(delta.DependsOn, ancestors) {
		return errors.New("V2 captured delta names another task")
	}
	if !slices.Equal(delta.AllowedPaths, task.Writes) {
		return errors.New("V2 captured delta was recaptured against another path set")
	}
	if delta.InputTree != attempt.InputTree {
		return errors.New("V2 captured delta does not replay against the staged base")
	}
	if len(delta.Patch) == 0 || len(delta.Paths) == 0 || !evidenceDigestShapePattern.MatchString("sha256:"+delta.PatchSHA256) {
		return errors.New("V2 captured delta is empty or unproven")
	}
	if digestOfBytes(delta.Patch) != "sha256:"+delta.PatchSHA256 {
		return errors.New("V2 captured delta proof does not match its bytes")
	}
	for _, path := range delta.Paths {
		if !v2PathWithin(path, task.Writes) {
			return errors.New("V2 captured path is outside the task")
		}
	}
	return nil
}

// v2PathWithin is the settlement-side recheck of the trusted capture. It never
// widens what repository.CaptureOrder already enforced.
func v2PathWithin(candidate string, allowed []string) bool {
	if candidate == "" || strings.ContainsAny(candidate, "\\\r\n\x00") || strings.HasPrefix(candidate, "/") {
		return false
	}
	for _, part := range strings.Split(candidate, "/") {
		if part == ".." || strings.EqualFold(part, ".git") || strings.EqualFold(part, ".gitmodules") {
			return false
		}
	}
	for _, root := range allowed {
		if candidate == root || strings.HasPrefix(candidate, root+"/") {
			return true
		}
	}
	return false
}

func (d *V2Desk) v2CreditSample(order V2Order, proposal V2ProposalState, state V2ExecutionState, attempt V2Attempt, task spec.V2Task, result V2AttemptResult, now time.Time) (V2SampleRecord, error) {
	if result.Sample == nil {
		return V2SampleRecord{}, errors.New("V2 sample attempt has no probe output")
	}
	checkpoint, ok := v2TaskCheckpoint(proposal.Frozen, task.ID)
	if !ok {
		return V2SampleRecord{}, errors.New("V2 sample task has no checkpoint")
	}
	fixture := v2SampleFixture(proposal.Frozen, task)
	if !evidenceDigestShapePattern.MatchString(fixture) {
		return V2SampleRecord{}, errors.New("V2 sample checkpoint has no approved fixture")
	}
	if result.Sample.Fixture != fixture || result.Sample.ProducerTree != attempt.InputTree {
		return V2SampleRecord{}, errors.New("V2 sample probe output is not bound to its tree")
	}
	if !evidenceDigestShapePattern.MatchString(result.Sample.Probe) {
		return V2SampleRecord{}, errors.New("V2 sample probe is not pinned")
	}
	if pinned := d.policy.Runtime.SampleProbe.Digest; pinned != "" && result.Sample.Probe != pinned {
		return V2SampleRecord{}, errors.New("V2 sample probe differs from the pinned program")
	}
	record := V2SampleRecord{
		Schema: v2SampleSchema, Order: order.ID, Checkpoint: checkpoint.ID, Task: task.ID,
		Repository: task.Repository, Base: attempt.Base, Sample: result.Sample.Sample,
		Fixture: fixture, ProducerTree: v2BoundTree(attempt.InputTree), Probe: result.Sample.Probe,
		Inputs: v2SampleInputs(task, state), ProducedAt: now,
	}
	if err := record.valid(); err != nil {
		return V2SampleRecord{}, err
	}
	return record, nil
}

func (d *V2Desk) v2RecordedSettlement(id, attemptID string, receipt V2Receipt) (V2AttemptSettlement, error) {
	settlement := V2AttemptSettlement{Order: id, Attempt: attemptID, Receipt: receipt, Replayed: true}
	order, _, err := d.Load(id)
	if err != nil {
		return settlement, err
	}
	state, err := v2ExecutionState(&order)
	if err != nil {
		return settlement, err
	}
	attempt, ok := state.Attempts[attemptID]
	if !ok {
		return settlement, errors.New("unknown V2 attempt")
	}
	settlement.Task, settlement.Status, settlement.Usage = attempt.Task, attempt.Status, attempt.Usage
	settlement.Credited = attempt.Status == V2AttemptSucceeded
	settlement.Hold = order.Hold
	if attempt.Blocker != nil {
		copied := *attempt.Blocker
		settlement.Question = &copied
	}
	return settlement, nil
}

// V2AttemptCancellation is one individual cancellation. The handle must match
// the attempt's own handle; a sibling's handle cannot cancel it. Cleanup is
// confirmed separately, and an unconfirmed cancel leaves the attempt uncertain.
type V2AttemptCancellation struct {
	Attempt string
	Cancel  string
	Reason  string
	Usage   V2AttemptUsage
	Cleanup bool
}

// V2CancelAttempt settles usage and cancels one attempt without crediting it.
// Dependents keep waiting. An unconfirmed cleanup sets Uncertain and blocks a
// duplicate claim until V2ReconcileAttempt confirms the guest is gone.
func (d *V2Desk) V2CancelAttempt(id string, ev V2Event, in V2AttemptCancellation) (V2AttemptSettlement, error) {
	if err := ev.Validate(); err != nil {
		return V2AttemptSettlement{}, err
	}
	if ev.Project != d.policy.Project {
		return V2AttemptSettlement{}, errors.New("V2 cancellation event names another project")
	}
	if order, _, err := d.Load(id); err == nil {
		if recorded, ok := order.Actions[ev.ID]; ok {
			if recorded.EventDigest != ev.Digest {
				return V2AttemptSettlement{}, errV2Conflict
			}
			return d.v2RecordedSettlement(id, in.Attempt, recorded)
		}
	}
	var settlement V2AttemptSettlement
	_, err := d.Update(id, ev, func(order *V2Order) (string, error) {
		state, err := v2ExecutionState(order)
		if err != nil {
			return "", err
		}
		attempt, ok := state.Attempts[in.Attempt]
		if !ok {
			return "", errors.New("unknown V2 attempt")
		}
		if attempt.Status != V2AttemptRunning && attempt.Status != V2AttemptAdmitted {
			return "", errors.New("V2 attempt is already settled")
		}
		if in.Cancel == "" || in.Cancel != attempt.Cancel {
			return "", errors.New("V2 cancellation handle does not match the attempt")
		}
		if in.Usage.Micros < 0 || in.Usage.Micros > attempt.ReservedMicros {
			return "", errors.New("V2 cancellation usage is outside its reservation")
		}
		if in.Usage.Micros > 0 && !evidenceDigestShapePattern.MatchString(in.Usage.Receipt) {
			return "", errors.New("V2 cancellation usage has no measurement")
		}
		if attempt.Kind == "code" {
			state.Spend.AttemptReserved = max(state.Spend.AttemptReserved-attempt.ReservedMicros, 0)
			state.Spend.AttemptSettled += in.Usage.Micros
		} else {
			state.Spend.EffectReserved = max(state.Spend.EffectReserved-attempt.ReservedMicros, 0)
			state.Spend.EffectSettled += in.Usage.Micros
		}
		attempt.Status = V2AttemptCancelled
		attempt.Usage = in.Usage
		attempt.Uncertain = !in.Cleanup
		attempt.CancelReason = v2BoundedReason(in.Reason)
		attempt.Observation = V2AttemptObservation{Receipt: in.Usage.Receipt, Phases: []string{"agent"}, Cleanup: in.Cleanup}
		attempt.Settled = d.Now()
		state.Attempts[attempt.ID] = attempt
		settlement = V2AttemptSettlement{Order: order.ID, Attempt: attempt.ID, Task: attempt.Task, Status: attempt.Status, Outcome: "cancel", Usage: in.Usage}
		return "cancelled", state.store(order)
	})
	if err != nil {
		return settlement, err
	}
	if order, _, loadErr := d.Load(id); loadErr == nil {
		if receipt, ok := order.Actions[ev.ID]; ok {
			settlement.Receipt = receipt
		}
	}
	return settlement, nil
}

func v2BoundedReason(reason string) string {
	reason = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, reason)
	reason = strings.TrimSpace(reason)
	if len(reason) > 256 {
		reason = reason[:256]
	}
	return reason
}

// V2ReconcileAttempt clears the uncertain hold after owned resources are
// confirmed gone. Without confirmation the hold stays visible.
func (d *V2Desk) V2ReconcileAttempt(id string, ev V2Event, attemptID string, cleanup bool) (V2Attempt, error) {
	if !cleanup {
		return V2Attempt{}, errors.New("V2 attempt cleanup is not confirmed")
	}
	event := ev
	var reconciled V2Attempt
	_, err := d.Update(id, event, func(order *V2Order) (string, error) {
		state, err := v2ExecutionState(order)
		if err != nil {
			return "", err
		}
		attempt, ok := state.Attempts[attemptID]
		if !ok {
			return "", errors.New("unknown V2 attempt")
		}
		if attempt.Status != V2AttemptCancelled && attempt.Status != V2AttemptHeld {
			return "", errors.New("V2 attempt is not uncertain")
		}
		attempt.Uncertain = false
		attempt.Observation.Cleanup = true
		state.Attempts[attemptID] = attempt
		reconciled = attempt
		return "reconciled", state.store(order)
	})
	if err != nil {
		return V2Attempt{}, err
	}
	return reconciled, nil
}

// V2ResolveBlocker records one answer and returns the task to admission in a
// fresh attempt. The resolution is bounded guidance for the next packet.
func (d *V2Desk) V2ResolveBlocker(id string, ev V2Event, attemptID, resolution string) (V2Attempt, error) {
	resolution = v2BoundedReason(resolution)
	if resolution == "" {
		return V2Attempt{}, errors.New("V2 blocker resolution is empty")
	}
	var resolved V2Attempt
	_, err := d.Update(id, ev, func(order *V2Order) (string, error) {
		state, err := v2ExecutionState(order)
		if err != nil {
			return "", err
		}
		attempt, ok := state.Attempts[attemptID]
		if !ok || attempt.Status != V2AttemptBlocked || attempt.Blocker == nil {
			return "", errors.New("V2 attempt has no open question")
		}
		if attempt.Generation != order.Generation {
			return "", errors.New("stale V2 attempt generation")
		}
		blocker := *attempt.Blocker
		if blocker.Resolution != "" {
			return "", errors.New("V2 question was already resolved")
		}
		blocker.Resolution, blocker.Resolved = resolution, d.Now()
		attempt.Blocker = &blocker
		attempt.Status = V2AttemptResolved
		state.Guidance[attempt.Task] = append(state.Guidance[attempt.Task], resolution)
		if len(state.Guidance[attempt.Task]) > 8 {
			state.Guidance[attempt.Task] = state.Guidance[attempt.Task][len(state.Guidance[attempt.Task])-8:]
		}
		state.Attempts[attemptID] = attempt
		resolved = attempt
		return "resolved", state.store(order)
	})
	if err != nil {
		return V2Attempt{}, err
	}
	return resolved, nil
}

// ── repair and visibility ───────────────────────────────────────────────────

// V2Reopened names one task whose output was invalidated and the new task
// generation its next attempt must carry.
type V2Reopened struct {
	Task       string `json:"task"`
	Generation uint64 `json:"generation"`
}

// V2ReopenTask invalidates one task and every dependent, retires samples built
// on the old outputs and retires their checkpoint decisions. It is the repair
// seam: the next admission creates fresh attempts under the new task
// generations, while an attempt under an old generation can no longer settle.
func (d *V2Desk) V2ReopenTask(id string, ev V2Event, taskID, reason string) ([]V2Reopened, error) {
	if err := ev.Validate(); err != nil {
		return nil, err
	}
	reason = v2BoundedReason(reason)
	if reason == "" {
		return nil, errors.New("V2 task reopen needs a reason")
	}
	var reopened []V2Reopened
	_, err := d.Update(id, ev, func(order *V2Order) (string, error) {
		proposal, err := v2AttemptProposal(*order)
		if err != nil {
			return "", err
		}
		if _, ok := findV2Task(proposal.Frozen.Tasks, taskID); !ok {
			return "", errors.New("unknown V2 task")
		}
		state, err := v2ExecutionState(order)
		if err != nil {
			return "", err
		}
		var decisions V2DecisionState
		_ = order.Unit(v2DecisionUnit, &decisions)
		decisions.init()
		reopen := map[string]bool{taskID: true}
		for changed := true; changed; {
			changed = false
			for _, task := range proposal.Frozen.Tasks {
				if reopen[task.ID] {
					continue
				}
				if slices.ContainsFunc(task.Depends, func(dep string) bool { return reopen[dep] }) {
					reopen[task.ID] = true
					changed = true
				}
			}
		}
		bumped := map[string]bool{}
		bump := func(task string) {
			if bumped[task] {
				return
			}
			bumped[task] = true
			generation := state.Generations[task]
			if generation == 0 {
				generation = 1
			}
			generation++
			state.Generations[task] = generation
			delete(state.Outputs, task)
			reopened = append(reopened, V2Reopened{Task: task, Generation: generation})
		}
		ids := make([]string, 0, len(reopen))
		for task := range reopen {
			ids = append(ids, task)
		}
		slices.Sort(ids)
		for _, task := range ids {
			bump(task)
		}
		if retired := v2RetireStaleSamples(&state, &decisions, d.Now()); len(retired) > 0 {
			for _, task := range proposal.Frozen.Tasks {
				if task.Kind != "sample" {
					continue
				}
				checkpoint, ok := v2TaskCheckpoint(proposal.Frozen, task.ID)
				if !ok || !slices.Contains(retired, checkpoint.ID) || reopen[task.ID] {
					continue
				}
				bump(task.ID)
			}
			if err = v2SettleHold(order, &decisions, ev, "producer changed"); err != nil {
				return "", err
			}
			if err = order.PutUnit(v2DecisionUnit, decisions); err != nil {
				return "", err
			}
		}
		// Fence every nonterminal attempt of a reopened task. An admitted
		// attempt never started, so its reservation is released; a running
		// attempt keeps its full reservation as uncertain spend until its
		// terminal report is reconciled.
		for id, attempt := range state.Attempts {
			if !reopen[attempt.Task] || attempt.Generation != order.Generation {
				continue
			}
			if attempt.Status != V2AttemptAdmitted && attempt.Status != V2AttemptRunning {
				continue
			}
			running := attempt.Status == V2AttemptRunning
			if attempt.Kind == "code" {
				state.Spend.AttemptReserved = max(state.Spend.AttemptReserved-attempt.ReservedMicros, 0)
				if running {
					state.Spend.AttemptSettled += attempt.ReservedMicros
				}
			} else {
				state.Spend.EffectReserved = max(state.Spend.EffectReserved-attempt.ReservedMicros, 0)
				if running {
					state.Spend.EffectSettled += attempt.ReservedMicros
				}
			}
			attempt.Status = V2AttemptCancelled
			attempt.Uncertain = running
			attempt.CancelReason = "task-reopened"
			attempt.Settled = d.Now()
			state.Attempts[id] = attempt
		}
		slices.SortFunc(reopened, func(a, b V2Reopened) int { return strings.Compare(a.Task, b.Task) })
		return fmt.Sprintf("reopened:%d", len(reopened)), state.store(order)
	})
	if err != nil {
		return nil, err
	}
	return reopened, nil
}

// V2ExecutionStatus is the durable execution summary the console and health
// checks read. It carries no private worker content.
type V2ExecutionStatus struct {
	Order    string               `json:"order"`
	Grant    string               `json:"grant,omitempty"`
	Stage    string               `json:"stage"`
	Hold     string               `json:"hold,omitempty"`
	Attempts []V2Attempt          `json:"attempts,omitempty"`
	Outputs  []V2TaskOutput       `json:"outputs,omitempty"`
	Failures []V2SanitizedFailure `json:"failures,omitempty"`
	Samples  []V2SampleRecord     `json:"samples,omitempty"`
	Spend    V2ExecutionSpend     `json:"spend"`
}

// V2ExecutionStatusFor returns the sorted execution summary for one order.
func (d *V2Desk) V2ExecutionStatusFor(id string) (V2ExecutionStatus, error) {
	order, _, err := d.Load(id)
	if err != nil {
		return V2ExecutionStatus{}, err
	}
	state, err := v2ExecutionState(&order)
	if err != nil {
		return V2ExecutionStatus{}, err
	}
	status := V2ExecutionStatus{Order: order.ID, Grant: state.Grant, Stage: order.Stage, Hold: order.Hold, Spend: state.Spend}
	for _, attempt := range state.Attempts {
		status.Attempts = append(status.Attempts, attempt)
	}
	slices.SortFunc(status.Attempts, func(a, b V2Attempt) int { return a.Sequence - b.Sequence })
	for _, output := range state.Outputs {
		status.Outputs = append(status.Outputs, output)
	}
	slices.SortFunc(status.Outputs, func(a, b V2TaskOutput) int { return strings.Compare(a.Task, b.Task) })
	for _, failures := range state.Failures {
		status.Failures = append(status.Failures, failures...)
	}
	slices.SortFunc(status.Failures, func(a, b V2SanitizedFailure) int { return a.At.Compare(b.At) })
	for _, sample := range state.Samples {
		status.Samples = append(status.Samples, sample)
	}
	slices.SortFunc(status.Samples, func(a, b V2SampleRecord) int { return strings.Compare(a.Checkpoint, b.Checkpoint) })
	return status, nil
}
