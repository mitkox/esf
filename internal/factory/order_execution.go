package factory

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/mitkox/esf/internal/agentharness"
	"github.com/mitkox/esf/internal/evidence"
	"github.com/mitkox/esf/internal/repository"
	"github.com/mitkox/esf/internal/sandbox"
	"github.com/mitkox/esf/internal/sandbox/cube"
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

	// v2WorkerReportSchema is the strict stdout result of the installed runner.
	// The packet names it in OutputSchema; anything else is malformed output.
	v2WorkerReportSchema   = "esf/order/worker-result/v2"
	v2WorkerReportMaxBytes = 1 << 20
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

// errV2AttemptCleanupUnconfirmed reports that a failed teardown could not prove
// the attempt guest is gone. It is never replaced by a clean settlement.
var errV2AttemptCleanupUnconfirmed = errors.New("V2 attempt guest teardown is unconfirmed")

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
	// Projection is the digest of the qualified attempt's materialized
	// projection manifest. Qualification input derivation requires it; legacy
	// tests and attempts without a projector leave it empty.
	Projection string `json:"projection,omitempty"`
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
	Schema       string               `json:"schema"`
	Order        string               `json:"order"`
	Attempt      string               `json:"attempt"`
	Task         string               `json:"task"`
	Kind         string               `json:"kind"`
	Repository   string               `json:"repository"`
	Base         string               `json:"base"`
	Lease        string               `json:"lease"`
	Objective    string               `json:"objective"`
	Reads        []string             `json:"reads,omitempty"`
	Writes       []string             `json:"writes,omitempty"`
	Interfaces   map[string]string    `json:"interfaces,omitempty"`
	Checks       []V2WorkerCheck      `json:"checks,omitempty"`
	Choices      map[string]string    `json:"choices,omitempty"`
	Corrections  []string             `json:"corrections,omitempty"`
	Failures     []V2SanitizedFailure `json:"failures,omitempty"`
	Guidance     []string             `json:"guidance,omitempty"`
	Artifacts    []string             `json:"artifacts,omitempty"`
	Limits       V2WorkerLimits       `json:"limits"`
	OutputSchema string               `json:"output_schema"`
	Digest       string               `json:"digest"`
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
	if err := o.validateShape(); err != nil {
		return err
	}
	if !o.Cleanup {
		return errors.New("attempt cleanup is unconfirmed")
	}
	return nil
}

// validateShape checks the observation without requiring confirmed cleanup.
// Failure and blocker settlements record an unconfirmed cleanup as uncertain.
func (o V2AttemptObservation) validateShape() error {
	if !evidenceDigestShapePattern.MatchString(o.Receipt) || len(o.Phases) == 0 || len(o.Phases) > 8 {
		return errors.New("attempt observation is incomplete")
	}
	for _, phase := range o.Phases {
		if !slices.Contains([]string{"agent", "sample", "check", "capture"}, phase) {
			return errors.New("attempt observation names an unknown phase")
		}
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
		OutputSchema: v2WorkerReportSchema,
		Reads:        slices.Clone(task.Reads), Writes: slices.Clone(task.Writes),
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
	// Base and Projection are set by production projection staging: the real
	// pinned commit the attempt names and the approved projection manifest.
	Base       string
	Projection string
	Staged     repository.OrderDelta
}

// V2AttemptProjector is an optional trusted staging seam that materializes the
// captured attempt's final projection. Production hosts implement it so the
// qualification coordinator can derive the exact builder projection from the
// journal; test stagers may omit it.
type V2AttemptProjector interface {
	V2Projection(ctx context.Context, staged V2StageResult) ([]OrderV2ProjectedFile, error)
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
	return V2StageResult{Directory: s.Directory, Base: req.Base, InputTree: delta.OutputTree, Allowed: slices.Clone(req.Writes), Staged: delta}, nil
}

func (s V2SandboxStager) V2Apply(ctx context.Context, staged V2StageResult, patch []byte) (repository.OrderDelta, error) {
	base := repository.OrderDelta{OutputTree: staged.InputTree, ConfigSHA256: staged.Staged.ConfigSHA256}
	return repository.ApplyOrderPatch(ctx, s.Sandbox, staged.Directory, base, patch, staged.Allowed)
}

func (s V2SandboxStager) V2Cleanup(context.Context, V2StageResult) error { return nil }

// V2Projection materializes the local staging tree's final projection for
// qualification input derivation. It excludes Git metadata and enforces the
// same approved path and byte bounds as the worker host projector.
func (s V2SandboxStager) V2Projection(_ context.Context, staged V2StageResult) ([]OrderV2ProjectedFile, error) {
	if s.Directory == "" || staged.Directory != s.Directory {
		return nil, errors.New("V2 staging projection is not configured")
	}
	var files []OrderV2ProjectedFile
	var total int64
	err := filepath.WalkDir(s.Directory, func(name string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			if entry.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		rel, err := filepath.Rel(s.Directory, name)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if orderV2QualifProjectionPath(rel) != nil {
			return nil
		}
		if !entry.Type().IsRegular() {
			return errors.New("V2 staging projection contains a non-regular file")
		}
		data, err := os.ReadFile(name)
		if err != nil || len(data) == 0 || int64(len(data)) > v2HostMaxProjectionFile {
			return errors.New("V2 staging projection file is unreadable or oversized")
		}
		total += int64(len(data))
		if total > v2HostMaxProjectionBytes || len(files) >= v2HostMaxProjectionFiles {
			return errors.New("V2 staging projection exceeds its bound")
		}
		files = append(files, OrderV2ProjectedFile{Path: rel, Digest: digestOfBytes(data), Data: data})
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, errors.New("V2 staging projection is empty")
	}
	slices.SortFunc(files, func(a, b OrderV2ProjectedFile) int { return strings.Compare(a.Path, b.Path) })
	return files, nil
}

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
	Projection    string
}

// V2AttemptExecutor runs the installed harness in trusted staging and returns
// only a bounded outcome. It cannot write the journal.
type V2AttemptExecutor interface {
	V2Execute(ctx context.Context, req V2AttemptExecution) (V2AttemptResult, error)
}

// V2AttemptSettlement reports exactly what one settlement changed.
type V2AttemptSettlement struct {
	Order     string            `json:"order"`
	Attempt   string            `json:"attempt"`
	Task      string            `json:"task"`
	Status    string            `json:"status"`
	Outcome   string            `json:"outcome"`
	Credited  bool              `json:"credited"`
	Hold      string            `json:"hold,omitempty"`
	Uncertain bool              `json:"uncertain,omitempty"`
	Question  *V2AttemptBlocker `json:"question,omitempty"`
	Usage     V2AttemptUsage    `json:"usage"`
	Receipt   V2Receipt         `json:"receipt"`
	Replayed  bool              `json:"replayed,omitempty"`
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
	cleanup := func(staged V2StageResult) bool {
		return stager.V2Cleanup(ctx, staged) == nil
	}
	settleFailure := func(class, detail string, cleanupConfirmed bool) (V2AttemptSettlement, error) {
		return d.V2SettleAttempt(id, d.v2InternalEvent("settle", attemptID, map[string]string{"attempt": attemptID}), V2AttemptResult{
			Attempt: attemptID, Outcome: V2OutcomeFailure, Failure: class, FailureDetail: detail,
			Observation: V2AttemptObservation{Receipt: digestOfBytes([]byte("attempt-failed")), Phases: []string{"agent"}, Cleanup: cleanupConfirmed},
			Usage:       V2AttemptUsage{Micros: 0, Receipt: v2NoUsageReceipt},
		})
	}
	staged, err := stager.V2Stage(ctx, V2StageRequest{
		Order: id, Attempt: attempt.ID, Task: task.ID, Repository: task.Repository,
		Base: attempt.Base, Reads: attempt.Reads, Writes: attempt.Writes, Dependencies: dependencies,
	})
	if err != nil {
		return settleFailure("stage-failed", "", cleanup(staged))
	}
	if staged.Directory == "" || staged.InputTree == "" ||
		staged.Projection != "" && (staged.Base != attempt.Base || !evidenceDigestShapePattern.MatchString(staged.Projection)) {
		return settleFailure("stage-failed", "", cleanup(staged))
	}
	attempt, packet, err := d.v2BindPacket(id, attemptID, staged.InputTree)
	if err != nil {
		cleaned := cleanup(staged)
		settlement, settleErr := settleFailure("stage-failed", "", cleaned)
		if settleErr != nil {
			if !cleaned {
				settleErr = errors.Join(settleErr, errV2AttemptCleanupUnconfirmed)
			}
			return V2AttemptSettlement{}, errors.Join(err, settleErr)
		}
		return settlement, nil
	}
	// Reload the state that now carries the bound input tree. The packet bytes
	// come from the binding transition, not a second derivation: a concurrent
	// sibling settlement may change remaining limits between the two.
	order, _, err = d.Load(id)
	if err != nil {
		if !cleanup(staged) {
			return V2AttemptSettlement{}, errors.Join(err, errV2AttemptCleanupUnconfirmed)
		}
		return V2AttemptSettlement{}, err
	}
	state, err = v2ExecutionState(&order)
	if err != nil {
		if !cleanup(staged) {
			return V2AttemptSettlement{}, errors.Join(err, errV2AttemptCleanupUnconfirmed)
		}
		return V2AttemptSettlement{}, err
	}
	execution := V2AttemptExecution{Attempt: attempt, Packet: packet, Directory: staged.Directory}
	if task.Kind == "sample" {
		request, requestErr := d.v2TaskSampleRequest(order, proposal, task, attempt, state)
		if requestErr != nil {
			return settleFailure("probe-failed", "", cleanup(staged))
		}
		execution.Sample = &request
	}
	result, err := executor.V2Execute(ctx, execution)
	if err != nil {
		return settleFailure("execution-failed", "", cleanup(staged))
	}
	result.Attempt = attemptID
	if result.Packet == "" && (result.Outcome == V2OutcomeChange || result.Outcome == V2OutcomeSample || result.Outcome == V2OutcomeCheck) {
		result.Packet = packet.Digest
	}
	// Replay the worker's proposal against the staging guest before teardown:
	// the capture and its proof live only in the approved staged tree.
	if result.Outcome == V2OutcomeChange || result.Outcome == V2OutcomeSample || result.Outcome == V2OutcomeCheck {
		switch {
		case task.Kind == "code" && result.Outcome == V2OutcomeChange:
			if len(result.Patch) == 0 {
				return settleFailure("empty-patch", "", cleanup(staged))
			}
			capture, captureErr := stager.V2Apply(ctx, staged, result.Patch)
			if captureErr != nil {
				class, _ := v2DeltaFailure(captureErr)
				return settleFailure(class, "", cleanup(staged))
			}
			if projector, ok := stager.(V2AttemptProjector); ok {
				projection, projErr := projector.V2Projection(ctx, staged)
				if projErr != nil {
					return settleFailure("stage-failed", "projection unavailable", cleanup(staged))
				}
				projectionDigest, storeErr := d.storeQualificationProjection(projection, staged.Base, capture.OutputTree)
				if storeErr != nil {
					return settleFailure("stage-failed", "projection unavailable", cleanup(staged))
				}
				result.Projection = projectionDigest
			}
			capture.ItemID, capture.DependsOn, capture.AllowedPaths = task.ID, v2SameRepoAncestors(proposal.Frozen.Tasks, task), slices.Clone(task.Writes)
			result.Capture = &capture
		case task.Kind == "sample" && result.Outcome == V2OutcomeSample:
			if result.Sample == nil {
				return settleFailure("probe-failed", "", cleanup(staged))
			}
		case task.Kind == "check" || task.Kind == "readonly" || task.Kind == "capture":
			if result.Outcome != V2OutcomeCheck {
				return settleFailure("malformed-output", "", cleanup(staged))
			}
		default:
			return settleFailure("malformed-output", "", cleanup(staged))
		}
	}
	if !cleanup(staged) {
		result.Observation.Cleanup = false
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

// V2TaskDelta returns one credited task's captured delta for assembly.
// Qualification uses this seam instead of V1 work order types.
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
			if err = result.Observation.validateShape(); err != nil {
				return "", err
			}
			settleSpend()
			attempt.Uncertain = attempt.Uncertain || !result.Observation.Cleanup
			settlement.Uncertain = attempt.Uncertain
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
				output.Projection = result.Projection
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
	settlement.Uncertain = attempt.Uncertain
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
		settlement = V2AttemptSettlement{Order: order.ID, Attempt: attempt.ID, Task: attempt.Task, Status: attempt.Status, Outcome: "cancel", Uncertain: attempt.Uncertain, Usage: in.Usage}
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
		if !attempt.Uncertain {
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

// ── production attempt environment ──────────────────────────────────────────
//
// The production environment is the only component that creates a V2 guest for
// an attempt. It uses the admitted KTD4 creation adapter, materializes the
// approved KTD3 projection as one local commit (no history, remote or submodule
// content), stages the dependency deltas, runs the pinned installed harness
// with the bound packet on stdin, and confirms guest teardown. Journal writes
// stay in V2RunAttempt/V2SettleAttempt on the coordinator side.

// V2WorkerReport is the installed runner's strict stdout result. The factory
// derives the patch, observation and usage itself; the worker only proposes a
// change, names a blocker or reports a failure class.
type V2WorkerReport struct {
	Schema  string            `json:"schema"`
	Attempt string            `json:"attempt"`
	Packet  string            `json:"packet"`
	Lease   string            `json:"lease"`
	Outcome string            `json:"outcome"`
	Patch   []byte            `json:"patch,omitempty"`
	Blocker *V2AttemptBlocker `json:"blocker,omitempty"`
	Failure string            `json:"failure,omitempty"`
	Detail  string            `json:"detail,omitempty"`
}

// V2AttemptMeter runs one workload inside the observer's metered window. It
// returns the journal usage, the signed measurement when one was issued, and
// the workload error. Production uses OrderRuntime.Meter; tests inject a fake
// peer through the same seam.
type V2AttemptMeter func(ctx context.Context, guest sandbox.Sandbox, lease string, limit int64, run func(context.Context) error) (V2AttemptUsage, *OrderUsage, error)

// V2AttemptEnvironment is one admitted attempt's trusted execution boundary.
// V2Cleanup and V2Release are idempotent and must confirm the guest is gone.
type V2AttemptEnvironment interface {
	V2Stager
	V2AttemptExecutor
	V2Release(ctx context.Context) error
}

// V2AttemptEnvironmentFactory opens the trusted environment for one attempt.
type V2AttemptEnvironmentFactory func(ctx context.Context, attempt V2Attempt) (V2AttemptEnvironment, error)

// V2AttemptHostDeps is the operator configuration the production environment
// uses. Tests inject a fake provider and harness registry through the same
// struct so the worker wiring is exercised end to end.
type V2AttemptHostDeps struct {
	Desk      *V2Desk
	Config    Config
	Provider  sandbox.Provider
	Repos     *repository.Provider
	Harnesses *agentharness.Registry
	Guard     *V2CreateGuard
	Meter     V2AttemptMeter
	// SettleFunds books the signed project-ledger measurement once. Production
	// always sets it; a test peer may omit it and RequireFundingSettlement.
	SettleFunds              func(ctx context.Context, orderID string, attempt V2Attempt, usage OrderUsage) error
	RequireFundingSettlement bool
	Now                      func() time.Time
}

const (
	v2HostMaxProjectionFiles = 4096
	v2HostMaxProjectionFile  = 8 << 20
	v2HostMaxProjectionBytes = 128 << 20
	v2HostMaxPacketBytes     = 4 << 20
	v2HostMaxPatchBytes      = 64 << 20
)

// NewV2AttemptEnvironmentFactory validates every execution pin before a worker
// advertises attempts. A protected coordinator with missing execution
// configuration fails at startup instead of fencing each attempt later.
func NewV2AttemptEnvironmentFactory(deps V2AttemptHostDeps) (V2AttemptEnvironmentFactory, error) {
	if deps.Desk == nil || deps.Provider == nil || deps.Repos == nil || deps.Harnesses == nil {
		return nil, errors.New("V2 attempt execution needs a provider, projection source and harness registry")
	}
	if !deps.Desk.Protected() {
		return nil, errors.New("V2 attempt execution requires protected V2 mode")
	}
	rt := deps.Desk.Policy().Runtime
	allowOut := rt.AllowOut
	if deps.Desk.profile != nil {
		allowOut = deps.Desk.profile.ExecutionAllowOut(rt.AllowOut)
	}
	if rt.Template == "" || rt.TimeoutSeconds <= 0 || rt.TimeoutSeconds > 7200 || len(allowOut) == 0 ||
		rt.Model == "" || !evidenceDigestShapePattern.MatchString(rt.AgentDigest) {
		return nil, errors.New("invalid protected V2 execution settings")
	}
	pin, err := deps.Config.OrderHarnessDigest(rt.Harness)
	if err != nil || pin != rt.HarnessDigest {
		return nil, errors.New("V2 harness pin does not match the grant")
	}
	declared, ok := deps.Config.Harnesses[rt.Harness]
	if !ok || declared.Model != rt.Model {
		return nil, errors.New("V2 harness model does not match the grant")
	}
	if _, err = rt.agentProgram(deps.Config); err != nil {
		return nil, errors.New("V2 agent program is not approved")
	}
	if _, err := deps.Harnesses.Resolve(rt.Harness); err != nil {
		return nil, err
	}
	if len(rt.SampleProbe.Digest) != 0 && !evidenceDigestShapePattern.MatchString(rt.SampleProbe.Digest) {
		return nil, errors.New("V2 sample probe pin is invalid")
	}
	if rt.SampleProbe.Path != "" && !strings.HasPrefix(rt.SampleProbe.Path, "/opt/") {
		return nil, errors.New("V2 sample probe must be operator-installed")
	}
	meter := deps.Meter
	if meter == nil {
		if !filepath.IsAbs(rt.SocketPath) || len(rt.ObserverKey) != ed25519.PublicKeySize ||
			!evidenceDigestShapePattern.MatchString(rt.PolicyDigest) || rt.Model == "" {
			return nil, errors.New("V2 attempt execution needs a pinned observer meter")
		}
	}
	now := deps.Now
	if now == nil {
		now = deps.Desk.Now
	}
	return func(ctx context.Context, attempt V2Attempt) (V2AttemptEnvironment, error) {
		attemptMeter := meter
		if attemptMeter == nil {
			attemptMeter = v2AdmittedAttemptMeter(deps.Desk, attempt)
		}
		return openV2AttemptHost(ctx, deps, attemptMeter, now, attempt)
	}, nil
}

// v2AttemptHost is one live attempt guest plus its staged projection.
type v2AttemptHost struct {
	deps     V2AttemptHostDeps
	meter    V2AttemptMeter
	now      func() time.Time
	attempt  V2Attempt
	proposal V2ProposalState
	harness  agentharness.Harness
	agent    OrderProgram
	guest    sandbox.Sandbox
	dest     string

	mirror     string
	expect     string
	staged     bool
	stage      V2StageResult
	released   bool
	releaseErr error
}

// V2AttemptEnvironmentDatabase is the per-attempt database/schema view derived
// from the pinned slice environment manifest. Unrelated manifest fields and
// secrets never enter this view.
type V2AttemptEnvironmentDatabase struct {
	Endpoint string `json:"endpoint,omitempty"`
	Database string `json:"database,omitempty"`
	Schema   string `json:"schema,omitempty"`
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
	CA       string `json:"ca_pem,omitempty"`
}

// V2AttemptEnvironmentView is the attempt-specific derived environment file
// delivered only to the execution-attempt guest. It carries the per-attempt
// database view and lab CA, never the verbatim source manifests or unrelated
// manifest secrets, and never enters the model worker packet.
type V2AttemptEnvironmentView struct {
	Schema          string    `json:"schema"`
	Order           string    `json:"order"`
	Attempt         string    `json:"attempt"`
	Task            string    `json:"task,omitempty"`
	OrderGeneration uint64    `json:"order_generation,omitempty"`
	IssuedAt        time.Time `json:"issued_at"`
	// CredentialExpiresAt is metadata until the lab provisions the attempt
	// database role and enforces the lifetime; ESF derives only the attempt
	// identifier and credential template.
	CredentialExpiresAt time.Time                               `json:"credential_expires_at,omitzero"`
	Database            *V2AttemptEnvironmentDatabase           `json:"database,omitempty"`
	Databases           map[string]V2AttemptEnvironmentDatabase `json:"databases,omitempty"`
}

var (
	// v2AttemptIDPattern admits only lowercase attempt IDs whose full slug can
	// be preserved inside a PostgreSQL identifier.
	v2AttemptIDPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)
	// v2AttemptIdentifierPattern is a lowercase unquoted PostgreSQL identifier
	// of at most 63 bytes.
	v2AttemptIdentifierPattern = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)
	// v2AttemptPrefixPattern is a safe shared identifier prefix. It is never
	// normalized; malformed, padded or uppercase prefixes fail closed.
	v2AttemptPrefixPattern = regexp.MustCompile(`^[a-z_][a-z0-9_]*$`)
)

// v2AttemptSlug derives the attempt-unique suffix. Attempt IDs are validated
// strictly and hyphens become underscores; distinct valid IDs cannot collide
// because underscores are not admitted in raw attempt IDs.
func v2AttemptSlug(attemptID string) (string, error) {
	if !v2AttemptIDPattern.MatchString(attemptID) {
		return "", fmt.Errorf("attempt identifier %q is malformed or exceeds the database identifier bound", attemptID)
	}
	return strings.ReplaceAll(attemptID, "-", "_"), nil
}

// v2AttemptBoundIdentifier returns a strictly validated, attempt-bound
// identifier of at most 63 bytes. Explicit names are rejected unless they are
// already malformed-free lowercase identifiers bound to this attempt through
// {{attempt}} or the complete attempt slug; explicit names are never rewritten
// or truncated. A shared prefix is validated and, when necessary, truncated so
// the complete attempt-unique suffix survives.
func v2AttemptBoundIdentifier(explicit, prefix, fallback, slug string) (string, error) {
	if len(slug) == 0 || len(slug) > 63 || !v2AttemptIdentifierPattern.MatchString(slug) {
		return "", fmt.Errorf("attempt slug %q is malformed", slug)
	}
	if strings.Contains(explicit, "{{attempt}}") {
		candidate := strings.ReplaceAll(explicit, "{{attempt}}", slug)
		if len(candidate) > 63 || !v2AttemptIdentifierPattern.MatchString(candidate) || !strings.Contains(candidate, slug) {
			return "", fmt.Errorf("explicit attempt identifier template is malformed, unbound or exceeds 63 characters")
		}
		return candidate, nil
	}
	if explicit != "" {
		if len(explicit) > 63 || !v2AttemptIdentifierPattern.MatchString(explicit) {
			return "", fmt.Errorf("explicit attempt identifier %q is malformed or exceeds 63 characters", explicit)
		}
		if !strings.Contains(explicit, slug) {
			return "", fmt.Errorf("explicit attempt identifier %q is not bound to attempt %q", explicit, slug)
		}
		return explicit, nil
	}
	if prefix == "" {
		prefix = fallback
	}
	if prefix != "" && (len(prefix) > 63 || !v2AttemptPrefixPattern.MatchString(prefix)) {
		return "", fmt.Errorf("attempt identifier prefix %q is malformed or too long", prefix)
	}
	if len(prefix)+len(slug) > 63 {
		keep := 63 - len(slug)
		if keep == 0 {
			prefix = ""
		} else {
			if keep < len(prefix) {
				prefix = prefix[:keep]
			}
		}
	}
	value := prefix + slug
	if len(value) == 0 || len(value) > 63 || !v2AttemptIdentifierPattern.MatchString(value) {
		return "", fmt.Errorf("attempt identifier derived from prefix %q is invalid", prefix)
	}
	return value, nil
}

// v2AttemptBoundPassword substitutes {{attempt}} in a non-empty database
// password template and refuses a static password that is not bound to the
// attempt. Empty passwords remain absent.
func v2AttemptBoundPassword(raw, slug string) (string, error) {
	if raw == "" {
		return "", nil
	}
	if len(raw) > 512 || strings.TrimSpace(raw) != raw || strings.ContainsAny(raw, "\x00\r\n") {
		return "", errors.New("attempt database password is malformed or oversized")
	}
	if !strings.Contains(raw, "{{attempt}}") && !strings.Contains(raw, slug) {
		return "", errors.New("attempt database password is not bound to the attempt; use {{attempt}}")
	}
	value := strings.ReplaceAll(raw, "{{attempt}}", slug)
	if len(value) == 0 || len(value) > 512 || strings.TrimSpace(value) != value || strings.ContainsAny(value, "\x00\r\n") {
		return "", errors.New("attempt database password template is malformed or oversized")
	}
	return value, nil
}

// v2ValidateExecutionAllowOut verifies a split-profile execution attempt's
// allowlist against the database endpoint hosts derived from the pinned
// environment manifests. Only those database hosts may overlap the trial
// allowlist, every derived database host must be reachable, and a split
// profile without a pinned database endpoint fails closed. Legacy profiles
// keep their runtime-derived execution allowlist behavior.
func v2ValidateExecutionAllowOut(profile OrderV2Profile, allowOut []string, view V2AttemptEnvironmentView) error {
	if !profile.Trial.egressSplitConfigured() {
		return nil
	}
	endpoints := map[string]bool{}
	if view.Database != nil && view.Database.Endpoint != "" {
		endpoints[view.Database.Endpoint] = true
	}
	for _, name := range slices.Sorted(maps.Keys(view.Databases)) {
		if endpoint := view.Databases[name].Endpoint; endpoint != "" {
			endpoints[endpoint] = true
		}
	}
	if len(endpoints) == 0 {
		return errors.New("split execution egress requires a pinned database endpoint")
	}
	dbHosts := map[string]bool{}
	for endpoint := range endpoints {
		host, err := cube.AllowOutHost(endpoint)
		if err != nil {
			return fmt.Errorf("V2 attempt database endpoint %q is invalid: %w", endpoint, err)
		}
		dbHosts[host] = true
	}
	trialHosts, err := cube.AllowOutHosts(profile.Trial.AllowOut)
	if err != nil {
		return fmt.Errorf("profile trial allowlist: %w", err)
	}
	trialSet := map[string]bool{}
	for _, host := range trialHosts {
		trialSet[host] = true
	}
	execHosts, err := cube.AllowOutHosts(allowOut)
	if err != nil {
		return fmt.Errorf("profile execution allowlist: %w", err)
	}
	execSet := map[string]bool{}
	for _, host := range execHosts {
		execSet[host] = true
		if trialSet[host] && !dbHosts[host] {
			return fmt.Errorf("execution allowlist host %s overlaps the trial guest allowlist but is not a pinned database endpoint", host)
		}
	}
	for _, host := range slices.Sorted(maps.Keys(dbHosts)) {
		if !execSet[host] {
			return fmt.Errorf("execution allowlist must include pinned database endpoint host %s", host)
		}
	}
	return nil
}

func v2StringField(object map[string]json.RawMessage, keys ...string) string {
	for _, key := range keys {
		raw, ok := object[key]
		if !ok {
			continue
		}
		var value string
		if json.Unmarshal(raw, &value) == nil && strings.TrimSpace(value) != "" {
			return value
		}
		var number json.Number
		if json.Unmarshal(raw, &number) == nil && number.String() != "" {
			return number.String()
		}
	}
	return ""
}

// v2BuildAttemptEnvironmentView derives the attempt-specific environment view
// from the pinned manifests. The view carries only the per-attempt database/
// schema/username identifiers, the attempt-scoped credential and the lab CA.
// Unrelated manifest fields (Keycloak/fixture credentials, tokens or other
// service settings) are not copied into the view. It is written only into the
// attempt guest, separately from the model worker packet.
func v2BuildAttemptEnvironmentView(attempt V2Attempt, files []V2EnvironmentManifestFile, cfg OrderV2ProfileAttemptEnvironment, now time.Time) (V2AttemptEnvironmentView, []byte, error) {
	view := V2AttemptEnvironmentView{
		Schema: V2AttemptEnvironmentViewSchema, Order: attempt.Order, Attempt: attempt.ID,
		Task: attempt.Task, OrderGeneration: attempt.Generation, IssuedAt: now.UTC(),
	}
	ttl := cfg.CredentialTTLSeconds
	if ttl <= 0 {
		ttl = 3600
	}
	if ttl < 1 || ttl > 86400 {
		return view, nil, errors.New("attempt environment credential lifetime is invalid")
	}
	view.CredentialExpiresAt = now.UTC().Add(time.Duration(ttl) * time.Second)
	for _, file := range files {
		if !v2EnvironmentManifestValid(file) {
			return view, nil, errors.New("attempt environment manifest is missing or tampered")
		}
		var object map[string]json.RawMessage
		if err := json.Unmarshal(file.Data, &object); err != nil || len(object) == 0 || object == nil {
			return view, nil, errors.New("attempt environment manifest is not a JSON object")
		}
		dbObject := map[string]json.RawMessage{}
		if raw, ok := object["database"]; ok {
			if json.Unmarshal(raw, &dbObject) != nil {
				dbObject = map[string]json.RawMessage{}
			}
		}
		attemptObject := map[string]json.RawMessage{}
		for _, key := range []string{"attempt", "attempt_environment"} {
			if raw, ok := object[key]; ok {
				if json.Unmarshal(raw, &attemptObject) == nil {
					break
				}
				attemptObject = map[string]json.RawMessage{}
			}
		}
		credObject := map[string]json.RawMessage{}
		for _, key := range []string{"attempt_credentials"} {
			if raw, ok := object[key]; ok {
				if json.Unmarshal(raw, &credObject) == nil {
					break
				}
				credObject = map[string]json.RawMessage{}
			}
		}
		slug, err := v2AttemptSlug(attempt.ID)
		if err != nil {
			return view, nil, err
		}
		databasePrefix := cfg.DatabasePrefix
		if databasePrefix == "" {
			databasePrefix = v2StringField(dbObject, "attempt_database_prefix", "database_prefix")
		}
		if databasePrefix == "" {
			databasePrefix = v2StringField(attemptObject, "database_prefix")
		}
		schemaPrefix := cfg.SchemaPrefix
		if schemaPrefix == "" {
			schemaPrefix = v2StringField(dbObject, "attempt_schema_prefix", "schema_prefix")
		}
		if schemaPrefix == "" {
			schemaPrefix = v2StringField(attemptObject, "schema_prefix")
		}
		usernamePrefix := cfg.UsernamePrefix
		if usernamePrefix == "" {
			usernamePrefix = v2StringField(dbObject, "attempt_username_prefix", "username_prefix")
		}
		if usernamePrefix == "" {
			usernamePrefix = v2StringField(attemptObject, "username_prefix")
		}
		// Explicit per-attempt names must be valid lowercase identifiers bound
		// to this attempt (contain its full slug or the {{attempt}} template).
		explicitDatabase := v2StringField(dbObject, "attempt_database")
		if explicitDatabase == "" {
			explicitDatabase = v2StringField(attemptObject, "database")
		}
		explicitSchema := v2StringField(dbObject, "attempt_schema")
		if explicitSchema == "" {
			explicitSchema = v2StringField(attemptObject, "schema")
		}
		explicitUsername := v2StringField(dbObject, "attempt_username", "username")
		if explicitUsername == "" {
			explicitUsername = v2StringField(credObject, "attempt_username", "username")
		}
		if explicitUsername == "" {
			explicitUsername = v2StringField(attemptObject, "username")
		}
		if explicitUsername == "" {
			explicitUsername = v2StringField(object, "attempt_username")
		}
		databaseName, err := v2AttemptBoundIdentifier(explicitDatabase, databasePrefix, "esf_attempt_", slug)
		if err != nil {
			return view, nil, fmt.Errorf("attempt database identifier: %w", err)
		}
		schemaName, err := v2AttemptBoundIdentifier(explicitSchema, schemaPrefix, "esf_attempt_", slug)
		if err != nil {
			return view, nil, fmt.Errorf("attempt schema identifier: %w", err)
		}
		username, err := v2AttemptBoundIdentifier(explicitUsername, usernamePrefix, "esf_attempt_", slug)
		if err != nil {
			return view, nil, fmt.Errorf("attempt username identifier: %w", err)
		}
		database := V2AttemptEnvironmentDatabase{
			Database: databaseName,
			Schema:   schemaName,
			Username: username,
			CA:       v2StringField(object, "ca_pem", "ca", "lab_ca", "ca_bundle", "ca_bundle_pem", "lab_ca_pem", "certificate_pem", "tls_ca_pem"),
		}
		database.Endpoint = v2StringField(dbObject, "endpoint")
		if database.Endpoint == "" {
			host := v2StringField(dbObject, "host")
			port := v2StringField(dbObject, "port")
			if host != "" && port != "" {
				database.Endpoint = host + ":" + port
			} else if host != "" {
				database.Endpoint = host
			} else {
				database.Endpoint = v2StringField(object, "database_endpoint", "db_endpoint")
			}
		}
		if database.CA == "" {
			database.CA = v2StringField(dbObject, "ca_pem", "ca", "lab_ca", "ca_bundle", "ca_bundle_pem", "lab_ca_pem", "certificate_pem", "tls_ca_pem")
		}
		if database.CA == "" {
			database.CA = v2StringField(attemptObject, "ca_pem", "ca", "lab_ca")
		}
		// The attempt gets its own database/schema/username and an attempt-bound
		// credential template. A generic top-level credentials object is never
		// read: only database/attempt_credentials containers and the explicit
		// top-level attempt_password/database_password fields are accepted.
		passwordRaw := v2StringField(credObject, "attempt_password", "role_password", "password", "secret")
		if passwordRaw == "" {
			passwordRaw = v2StringField(dbObject, "attempt_password", "role_password", "password", "secret")
		}
		if passwordRaw == "" {
			passwordRaw = v2StringField(object, "attempt_password", "database_password")
		}
		password, err := v2AttemptBoundPassword(passwordRaw, slug)
		if err != nil {
			return view, nil, err
		}
		database.Password = password
		if file.Name != "" {
			if view.Databases == nil {
				view.Databases = map[string]V2AttemptEnvironmentDatabase{}
			}
			view.Databases[file.Name] = database
		}
		if view.Database == nil && (database.Endpoint != "" || database.Password != "" || database.CA != "" || database.Database != "") {
			view.Database = &database
		}
	}
	raw, err := json.Marshal(view)
	if err != nil {
		return view, nil, err
	}
	if len(raw) == 0 || len(raw) > 1<<20 {
		return view, nil, errors.New("attempt environment view exceeds its bound")
	}
	return view, raw, nil
}

func writeV2AttemptEnvironment(ctx context.Context, guest sandbox.Sandbox, raw []byte, digest string) error {
	if guest == nil || ctx == nil || ctx.Err() != nil || len(raw) == 0 || len(raw) > 1<<20 || digestOfBytes(raw) != digest {
		return errors.New("attempt environment view requires a live guest and exact bytes")
	}
	if err := guest.WriteFile(ctx, V2AttemptEnvironmentPath, raw); err != nil {
		return fmt.Errorf("write attempt environment view: %w", err)
	}
	got, err := guest.ReadFile(ctx, V2AttemptEnvironmentPath)
	if err != nil || digestOfBytes(got) != digest {
		return errors.New("attempt guest did not retain the exact environment view")
	}
	return nil
}

func openV2AttemptHost(ctx context.Context, deps V2AttemptHostDeps, meter V2AttemptMeter, now func() time.Time, attempt V2Attempt) (*v2AttemptHost, error) {
	if !orderName.MatchString(attempt.Order) || !orderName.MatchString(attempt.ID) || !v2AttemptKind(attempt.Kind) ||
		attempt.Base == "" || attempt.Lease == "" || attempt.Generation == 0 && attempt.TaskGeneration == 0 {
		return nil, errors.New("invalid V2 attempt admission")
	}
	order, _, err := deps.Desk.Load(attempt.Order)
	if err != nil {
		return nil, errors.New("V2 attempt journal is unavailable")
	}
	if order.Stage != V2StageRunning || order.Hold != "" {
		return nil, errors.New("V2 attempt order is not admitting execution")
	}
	proposal, err := v2AttemptProposal(order)
	if err != nil {
		return nil, err
	}
	approved, ok := proposal.Envelope.Repositories[attempt.Repository]
	if !ok || approved.Base != attempt.Base {
		return nil, errors.New("V2 attempt repository is not pinned")
	}
	if _, err = v2CurrentGrant(order, now().UTC()); err != nil {
		return nil, err
	}
	harness, err := deps.Harnesses.Resolve(deps.Desk.Policy().Runtime.Harness)
	if err != nil {
		return nil, errors.New("V2 installed harness is unavailable")
	}
	agent, err := deps.Desk.Policy().Runtime.agentProgram(deps.Config)
	if err != nil {
		return nil, errors.New("V2 agent program is not approved")
	}
	if validator, ok := harness.(agentharness.ModelValidator); ok {
		if err = validator.ValidateModel(deps.Desk.Policy().Runtime.Model); err != nil {
			return nil, errors.New("V2 installed harness does not accept the model")
		}
	}
	budget, err := deps.Desk.BudgetPolicy()
	if err != nil {
		return nil, err
	}
	rt := deps.Desk.Policy().Runtime
	allowOut := slices.Clone(rt.AllowOut)
	var envFiles []V2EnvironmentManifestFile
	var envCfg OrderV2ProfileAttemptEnvironment
	var profile OrderV2Profile
	hasProfile := deps.Desk.hasV2Profile()
	if hasProfile {
		var profileErr error
		profile, profileErr = deps.Desk.V2Profile()
		if profileErr != nil {
			return nil, profileErr
		}
		allowOut = profile.ExecutionAllowOut(rt.AllowOut)
		envFiles, err = profile.EnvironmentManifests()
		if err != nil {
			return nil, err
		}
		envCfg = profile.Environment.Attempt
	}
	network, err := cube.GuestNetwork(allowOut)
	if err != nil {
		return nil, fmt.Errorf("V2 attempt guest network: %w", err)
	}
	var envRaw []byte
	envDigest := ""
	var envView V2AttemptEnvironmentView
	if len(envFiles) > 0 {
		envView, envRaw, err = v2BuildAttemptEnvironmentView(attempt, envFiles, envCfg, now())
		if err != nil {
			return nil, err
		}
		envDigest = digestOfBytes(envRaw)
	}
	if hasProfile {
		if err := v2ValidateExecutionAllowOut(profile, allowOut, envView); err != nil {
			return nil, err
		}
	}
	timeout := time.Duration(rt.TimeoutSeconds) * time.Second
	adapter := V2CreationAdapter{Provider: deps.Provider, Authority: deps.Desk, Guard: deps.Guard, Account: budget.Account, Now: now}
	guest, err := adapter.Create(ctx, attempt.Order, attempt.ID, deps.Desk.v2FlowAttemptPhase(attempt), attempt.Lease, sandbox.Spec{
		Template:    rt.Template,
		IdleTimeout: timeout,
		Metadata:    map[string]string{v2MetadataPurpose: "attempt"},
		Network:     network,
	})
	if err != nil {
		return nil, errors.New("V2 attempt guest was not admitted")
	}
	host := &v2AttemptHost{
		deps: deps, meter: meter, now: now, attempt: attempt, proposal: proposal,
		harness: harness, agent: agent, guest: guest, dest: "/workspace/repo",
	}
	if guest.Template() != rt.Template {
		return nil, host.releaseWithError(ctx, errors.New("V2 attempt guest came from the wrong template"))
	}
	if len(envRaw) > 0 {
		if writeErr := writeV2AttemptEnvironment(ctx, guest, envRaw, envDigest); writeErr != nil {
			return nil, host.releaseWithError(ctx, writeErr)
		}
	}
	return host, nil
}

// releaseWithError releases the attempt guest and joins an unconfirmed
// cleanup failure into the refusal that triggered the release.
func (h *v2AttemptHost) releaseWithError(ctx context.Context, cause error) error {
	if cause == nil {
		cause = errors.New("V2 attempt guest was refused")
	}
	if err := h.V2Release(ctx); err != nil {
		return errors.Join(cause, err)
	}
	return cause
}

// V2Stage materializes the approved projection and stages the dependency
// deltas. The guest's Git repository contains one local base commit with only
// the projected files: no history, remote or submodule content.
func (h *v2AttemptHost) V2Stage(ctx context.Context, req V2StageRequest) (V2StageResult, error) {
	if h.released {
		return V2StageResult{}, errors.New("V2 attempt guest is gone")
	}
	if h.staged {
		return h.stage, nil
	}
	if req.Order != h.attempt.Order || req.Attempt != h.attempt.ID || req.Base != h.attempt.Base ||
		req.Repository != h.attempt.Repository || req.Task != h.attempt.Task {
		return V2StageResult{}, errors.New("V2 staging request does not bind the attempt")
	}
	files, err := h.projectedFiles(ctx)
	if err != nil {
		return V2StageResult{}, err
	}
	base, err := repository.PrepareOrderProjection(ctx, h.guest, h.dest, files)
	if err != nil {
		return V2StageResult{}, fmt.Errorf("V2 projection staging failed: %w", err)
	}
	combined, err := repository.StageOrder(ctx, h.guest, h.dest, base.Commit, req.Dependencies)
	if err != nil {
		// The text stays inside trusted staging; V2RunAttempt settles only the
		// bounded stage-failed class.
		return V2StageResult{}, fmt.Errorf("V2 dependency staging failed: %w", err)
	}
	if combined.OutputTree == "" || combined.InputTree == "" || combined.ConfigSHA256 != base.ConfigSHA256 {
		return V2StageResult{}, fmt.Errorf("V2 dependency staging proof mismatch: trees=%s/%s config=%s/%s", combined.InputTree, combined.OutputTree, combined.ConfigSHA256, base.ConfigSHA256)
	}
	h.staged = true
	h.stage = V2StageResult{
		Directory: h.dest, InputTree: combined.OutputTree, Allowed: slices.Clone(req.Writes),
		Base: h.attempt.Base, Projection: base.Manifest, Staged: combined,
	}
	return h.stage, nil
}

// V2Projection materializes the attempt's final tree under the approved
// projection roots after the captured patch has been applied. The qualification
// coordinator stores these bytes as content-addressed journal blobs so a later
// worker can rebuild the exact builder projection without host sources.
func (h *v2AttemptHost) V2Projection(ctx context.Context, staged V2StageResult) ([]OrderV2ProjectedFile, error) {
	if h.released || !h.staged || staged.Directory != h.dest {
		return nil, errors.New("V2 attempt projection is unavailable")
	}
	ex, err := h.guest.Execute(ctx, sandbox.Command{Argv: []string{"find", h.dest, "-type", "f", "-print"}, Dir: "/workspace"})
	if err != nil || !ex.Succeeded() {
		return nil, errors.New("V2 attempt projection could not be listed")
	}
	roots, err := v2ProjectionRoots(h.proposal, h.attempt)
	if err != nil {
		return nil, errors.New("V2 attempt projection roots are unavailable")
	}
	prefix := h.dest + "/"
	seen := map[string]bool{}
	var files []OrderV2ProjectedFile
	var total int64
	for _, line := range bytes.Split(bytes.TrimSpace([]byte(ex.Stdout)), []byte("\n")) {
		full := string(line)
		if !strings.HasPrefix(full, prefix) {
			continue
		}
		rel := strings.TrimPrefix(full, prefix)
		if orderV2QualifProjectionPath(rel) != nil || seen[rel] || !slices.ContainsFunc(roots, func(root string) bool {
			return root == "." || rel == root || strings.HasPrefix(rel, root+"/")
		}) {
			continue
		}
		data, readErr := h.guest.ReadFile(ctx, prefix+rel)
		if readErr != nil || len(data) == 0 || int64(len(data)) > v2HostMaxProjectionFile {
			return nil, errors.New("V2 attempt projection file is unreadable or oversized")
		}
		total += int64(len(data))
		if total > v2HostMaxProjectionBytes || len(files) >= v2HostMaxProjectionFiles {
			return nil, errors.New("V2 attempt projection exceeds its bound")
		}
		seen[rel] = true
		files = append(files, OrderV2ProjectedFile{Path: rel, Digest: digestOfBytes(data), Data: data})
	}
	if len(files) == 0 {
		return nil, errors.New("V2 attempt projection is empty")
	}
	slices.SortFunc(files, func(a, b OrderV2ProjectedFile) int { return strings.Compare(a.Path, b.Path) })
	return files, nil
}

// projectedFiles reads the host projection through its verified manifest. It
// prefers the enrolled local source and a registered staging mirror; a remote
// enrollment without a mirror fails closed.
func (h *v2AttemptHost) projectedFiles(ctx context.Context) ([]repository.OrderProjectionFile, error) {
	roots, err := v2ProjectionRoots(h.proposal, h.attempt)
	if err != nil {
		return nil, err
	}
	mirror, expect, err := h.mirrorFor(ctx)
	if err != nil {
		return nil, err
	}
	projection, err := h.deps.Repos.Project(ctx, repository.ProjectionRequest{
		Kind: repository.SourceLocal, LocalPath: mirror, ExpectOrigin: expect,
		Revision: h.attempt.Base, Roots: roots,
		MaxFiles: v2HostMaxProjectionFiles, MaxFileBytes: v2HostMaxProjectionFile, MaxTotalBytes: v2HostMaxProjectionBytes,
	})
	if err != nil {
		return nil, errors.New("V2 approved source projection is unavailable")
	}
	defer projection.Close()
	if projection.Revision != h.attempt.Base || !evidenceDigestShapePattern.MatchString(projection.TreeDigest) {
		return nil, errors.New("V2 source projection does not match the pinned base")
	}
	files := make([]repository.OrderProjectionFile, 0, len(projection.Files))
	for _, entry := range projection.Files {
		data, readErr := projection.Read(entry.Path)
		if readErr != nil || digestOfBytes(data) != entry.Digest {
			return nil, errors.New("V2 source projection content changed after materialization")
		}
		files = append(files, repository.OrderProjectionFile{Path: entry.Path, Digest: entry.Digest, Data: data})
	}
	if len(files) == 0 {
		return nil, errors.New("V2 source projection is empty")
	}
	return files, nil
}

// mirrorFor resolves the enrolled repository to one registered local staging
// mirror. A remote enrollment has no mirror map in the shipped config yet, so
// this fails closed with the exact remaining projection gap.
func (h *v2AttemptHost) mirrorFor(ctx context.Context) (string, string, error) {
	repo := h.deps.Desk.Policy().Repositories[h.attempt.Repository]
	source := strings.TrimPrefix(repo.Source, "local:")
	if strings.HasPrefix(repo.Source, "local:") {
		for _, root := range h.deps.Config.Repositories.LocalPaths {
			if root == source {
				h.mirror, h.expect = root, ""
				return root, "", nil
			}
		}
		return "", "", errors.New("V2 staging source is not a registered local mirror")
	}
	for _, root := range h.deps.Config.Repositories.LocalPaths {
		probe, err := h.deps.Repos.Project(ctx, repository.ProjectionRequest{
			Kind: repository.SourceLocal, LocalPath: root, ExpectOrigin: repo.Source,
			Revision: h.attempt.Base, Roots: []string{"."},
		})
		if err == nil {
			_ = probe.Close()
			h.mirror, h.expect = root, repo.Source
			return root, repo.Source, nil
		}
	}
	return "", "", errors.New("V2 staging needs a registered local mirror for the enrolled remote")
}

func v2ProjectionRoots(proposal V2ProposalState, attempt V2Attempt) ([]string, error) {
	repo, ok := proposal.Envelope.Repositories[attempt.Repository]
	if !ok {
		return nil, errors.New("V2 attempt repository is not in the frozen envelope")
	}
	roots := append(slices.Clone(repo.Read), repo.Write...)
	slices.Sort(roots)
	roots = slices.Compact(roots)
	if len(roots) == 0 {
		return nil, errors.New("V2 frozen envelope has no readable roots")
	}
	return roots, nil
}

// V2Apply replays the worker's proposed patch against the staged input tree in
// trusted staging and returns the authoritative capture.
func (h *v2AttemptHost) V2Apply(ctx context.Context, staged V2StageResult, patch []byte) (repository.OrderDelta, error) {
	if !h.staged || staged.InputTree != h.stage.InputTree || h.released {
		return repository.OrderDelta{}, fmt.Errorf("V2 staging result is not bound: staged=%q prepared=%q ready=%v released=%v", staged.InputTree, h.stage.InputTree, h.staged, h.released)
	}
	delta, err := repository.ApplyOrderPatch(ctx, h.guest, h.dest, repository.OrderDelta{OutputTree: staged.InputTree, ConfigSHA256: staged.Staged.ConfigSHA256}, patch, staged.Allowed)
	if err != nil {
		return repository.OrderDelta{}, err
	}
	if delta.InputTree != staged.InputTree || delta.OutputTree == "" {
		return repository.OrderDelta{}, errors.New("V2 captured change does not replay against the staged base")
	}
	return delta, nil
}

// V2Execute runs the pinned installed harness or the pinned sample probe inside
// the metered guest. The worker packet is delivered as a file; only the strict
// stdout report is read back.
func (h *v2AttemptHost) V2Execute(ctx context.Context, req V2AttemptExecution) (V2AttemptResult, error) {
	if h.released || !h.staged {
		return V2AttemptResult{}, errors.New("V2 attempt environment is not ready")
	}
	if req.Attempt.ID != h.attempt.ID || req.Attempt.Order != h.attempt.Order || req.Directory != h.dest ||
		req.Packet.Attempt != h.attempt.ID || req.Packet.OutputSchema != v2WorkerReportSchema {
		return V2AttemptResult{}, errors.New("V2 worker packet does not bind the attempt")
	}
	switch h.attempt.Kind {
	case "code":
		return h.executeHarness(ctx, req)
	case "sample":
		return h.executeSample(ctx, req)
	default:
		return V2AttemptResult{}, errors.New("V2 attempt kind has no production executor")
	}
}

func (h *v2AttemptHost) executeHarness(ctx context.Context, req V2AttemptExecution) (V2AttemptResult, error) {
	rt := h.deps.Desk.Policy().Runtime
	limit := h.attempt.ReservedMicros
	if limit <= 0 {
		return V2AttemptResult{}, errors.New("V2 attempt has no funded ceiling")
	}
	var result V2AttemptResult
	usage, signed, meterErr := h.meter(ctx, h.guest, h.attempt.Lease, limit, func(runCtx context.Context) error {
		if verifyErr := h.agent.verify(runCtx, h.guest); verifyErr != nil {
			return errors.New("V2 installed agent integrity check failed")
		}
		if provErr := h.harness.Provision(runCtx, h.guest); provErr != nil {
			return errors.New("V2 installed harness provisioning failed")
		}
		packet, marshalErr := json.Marshal(req.Packet)
		if marshalErr != nil || len(packet) == 0 || len(packet) > v2HostMaxPacketBytes {
			return errors.New("V2 worker packet exceeds its bound")
		}
		out, runErr := h.harness.Run(runCtx, h.guest, agentharness.Task{
			RunID: h.attempt.ID, Prompt: string(packet), PromptPath: "/workspace/.esf-task.json",
			RepositoryDir: req.Directory, Model: rt.Model, Timeout: time.Duration(rt.TimeoutSeconds) * time.Second,
		})
		if runErr != nil {
			return errors.New("V2 installed harness did not run")
		}
		if !out.Succeeded() || out.Model != rt.Model || out.Harness != h.harness.Name() {
			return errors.New("V2 installed harness failed")
		}
		report, reportErr := v2ParseWorkerReport(out.Stdout, req.Packet, h.attempt)
		if reportErr != nil {
			return reportErr
		}
		result = V2AttemptResult{
			Attempt: h.attempt.ID, Outcome: report.Outcome, Packet: report.Packet,
			Patch: report.Patch, Blocker: report.Blocker, Failure: report.Failure, FailureDetail: report.Detail,
			Observation: v2HarnessObservation(out),
		}
		return nil
	})
	if settleErr := h.settleFunding(ctx, signed); settleErr != nil {
		return V2AttemptResult{}, errors.Join(meterErr, settleErr)
	}
	if meterErr != nil {
		if signed == nil {
			return V2AttemptResult{}, meterErr
		}
		// The observer charged for a workload that failed after it began. Book
		// the measured usage and let the loop admit a repair.
		return V2AttemptResult{
			Attempt: h.attempt.ID, Outcome: V2OutcomeFailure, Failure: "execution-failed", Usage: usage,
			Observation: V2AttemptObservation{Receipt: digestOf([]string{"esf/order/attempt/failure/v2", h.attempt.ID}), Phases: []string{"agent"}, Cleanup: true},
		}, nil
	}
	result.Usage = usage
	return result, nil
}

func (h *v2AttemptHost) executeSample(ctx context.Context, req V2AttemptExecution) (V2AttemptResult, error) {
	if req.Sample == nil {
		return V2AttemptResult{}, errors.New("V2 sample attempt has no probe request")
	}
	rt := h.deps.Desk.Policy().Runtime
	limit := h.attempt.ReservedMicros
	if limit <= 0 || !evidenceDigestShapePattern.MatchString(rt.SampleProbe.Digest) {
		return V2AttemptResult{}, errors.New("V2 sample probe is not pinned")
	}
	probe := V2PinnedSampleProbe{Sandbox: h.guest, Program: rt.SampleProbe}
	var result V2AttemptResult
	usage, signed, meterErr := h.meter(ctx, h.guest, h.attempt.Lease, limit, func(runCtx context.Context) error {
		out, probeErr := probe.V2ProbeSample(runCtx, *req.Sample)
		if probeErr != nil {
			return probeErr
		}
		result = V2AttemptResult{
			Attempt: h.attempt.ID, Outcome: V2OutcomeSample, Packet: req.Packet.Digest, Sample: &out,
			Observation: V2AttemptObservation{
				Receipt: digestOf([]string{"esf/order/attempt/sample/v2", out.Sample, out.ProducerTree, out.Probe}),
				Phases:  []string{"sample"}, Cleanup: true,
			},
		}
		return nil
	})
	if settleErr := h.settleFunding(ctx, signed); settleErr != nil {
		return V2AttemptResult{}, errors.Join(meterErr, settleErr)
	}
	if meterErr != nil {
		if signed == nil {
			return V2AttemptResult{}, meterErr
		}
		return V2AttemptResult{
			Attempt: h.attempt.ID, Outcome: V2OutcomeFailure, Failure: "execution-failed", Usage: usage,
			Observation: V2AttemptObservation{Receipt: digestOf([]string{"esf/order/attempt/failure/v2", h.attempt.ID}), Phases: []string{"agent"}, Cleanup: true},
		}, nil
	}
	result.Usage = usage
	return result, nil
}

// V2Cleanup destroys the guest and confirms it is gone.
func (h *v2AttemptHost) V2Cleanup(ctx context.Context, _ V2StageResult) error {
	return h.V2Release(ctx)
}

// V2Release is idempotent; it never reports success for an unconfirmed guest.
func (h *v2AttemptHost) V2Release(ctx context.Context) error {
	if h.released {
		return h.releaseErr
	}
	h.released = true
	if h.guest == nil {
		return nil
	}
	id := h.guest.ID()
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
	defer cancel()
	if err := h.deps.Provider.Destroy(cleanup, id); err != nil {
		h.releaseErr = errV2AttemptCleanupUnconfirmed
		return h.releaseErr
	}
	live, err := h.deps.Provider.List(cleanup)
	if err != nil {
		h.releaseErr = errV2AttemptCleanupUnconfirmed
		return h.releaseErr
	}
	for _, info := range live {
		if info.ID == id {
			h.releaseErr = errV2AttemptCleanupUnconfirmed
			return h.releaseErr
		}
	}
	return nil
}

// v2AdmittedAttemptMeter is the production attempt meter seam. It binds one
// attempt's lease and created guest to the coordinator desk, claims and commits
// the metering right through OrderRuntime.MeterAdmitted, observes around the
// whole guest workload and requires the signed final measurement.
func v2AdmittedAttemptMeter(desk *V2Desk, attempt V2Attempt) V2AttemptMeter {
	return func(ctx context.Context, guest sandbox.Sandbox, lease string, limit int64, run func(context.Context) error) (V2AttemptUsage, *OrderUsage, error) {
		if desk == nil || guest == nil || lease == "" || lease != attempt.Lease {
			return V2AttemptUsage{}, nil, errors.New("V2 attempt meter does not bind the admitted attempt")
		}
		reservation, err := desk.Reservation(attempt.Order, attempt.ID)
		if err != nil {
			return V2AttemptUsage{}, nil, err
		}
		if !slices.Contains([]string{V2PhaseAttempt, V2PhaseRepair, V2PhaseVerification}, reservation.Phase) ||
			reservation.CubeID == "" || reservation.CubeID != guest.ID() || limit != reservation.Micros {
			return V2AttemptUsage{}, nil, errors.New("V2 attempt meter does not bind the reserved guest or ceiling")
		}
		usage, err := desk.Policy().Runtime.MeterAdmitted(ctx, desk, attempt.Order, attempt.ID, lease, run)
		if len(usage.Reservation.Signature) == 0 || len(usage.Completion.Signature) == 0 {
			if err != nil {
				return V2AttemptUsage{}, nil, err
			}
			return V2AttemptUsage{}, nil, errors.New("V2 attempt meter returned no signed measurement")
		}
		micros := usage.Completion.Report.SpentMicros
		if micros < 0 || micros > limit {
			return V2AttemptUsage{}, nil, errors.New("V2 attempt meter returned an out-of-range measurement")
		}
		return V2AttemptUsage{Micros: micros, Receipt: digestOf(usage)}, &usage, err
	}
}

// settleFunding books the project-ledger measurement once. A protected worker
// fails closed when the signed measurement or its settlement is missing.
func (h *v2AttemptHost) settleFunding(ctx context.Context, usage *OrderUsage) error {
	if usage == nil {
		if h.deps.RequireFundingSettlement {
			return errors.New("V2 attempt has no signed funding settlement")
		}
		return nil
	}
	if h.deps.SettleFunds == nil {
		if h.deps.RequireFundingSettlement {
			return errors.New("V2 attempt funding settlement is not wired")
		}
		return nil
	}
	return h.deps.SettleFunds(ctx, h.attempt.Order, h.attempt, *usage)
}

func v2HarnessObservation(result agentharness.Result) V2AttemptObservation {
	return V2AttemptObservation{
		Receipt: digestOf([]string{
			"esf/order/attempt/observation/v2", result.Harness, result.Executable,
			digestOfBytes([]byte(result.Stdout)),
			result.StartedAt.UTC().Format(time.RFC3339Nano), result.CompletedAt.UTC().Format(time.RFC3339Nano),
		}),
		Phases: []string{"agent"}, Cleanup: true,
	}
}

// v2ParseWorkerReport is the strict stdout contract. It rejects unknown fields,
// trailing bytes, oversized output and any result that does not bind the exact
// attempt, packet digest and lease.
func v2ParseWorkerReport(stdout string, packet V2WorkerPacket, attempt V2Attempt) (V2WorkerReport, error) {
	var report V2WorkerReport
	if len(stdout) == 0 || len(stdout) > v2WorkerReportMaxBytes {
		return report, errors.New("V2 worker result is empty or oversized")
	}
	decoder := json.NewDecoder(strings.NewReader(stdout))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&report); err != nil {
		return V2WorkerReport{}, errors.New("V2 worker result is malformed")
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return V2WorkerReport{}, errors.New("V2 worker result has trailing data")
	}
	if report.Schema != v2WorkerReportSchema || report.Attempt != attempt.ID ||
		report.Packet != packet.Digest || report.Lease != attempt.Lease {
		return V2WorkerReport{}, errors.New("V2 worker result does not bind its attempt")
	}
	switch report.Outcome {
	case V2OutcomeChange:
		if len(report.Patch) == 0 || len(report.Patch) > v2HostMaxPatchBytes {
			return V2WorkerReport{}, errors.New("V2 worker proposed an empty or oversized change")
		}
	case V2OutcomeBlocker:
		if report.Blocker == nil || strings.TrimSpace(report.Blocker.Question) == "" || len(report.Blocker.Question) > 2048 ||
			len(report.Blocker.Options) > 8 || len(report.Blocker.Recommendation) > 2048 {
			return V2WorkerReport{}, errors.New("V2 worker reported an invalid blocker")
		}
	case V2OutcomeFailure:
		if report.Failure == "" {
			return V2WorkerReport{}, errors.New("V2 worker reported a failure without a class")
		}
		if !slices.Contains(v2FailureClasses, report.Failure) {
			report.Failure = "execution-failed"
		}
		if len(report.Detail) > 4096 {
			report.Detail = report.Detail[:4096]
		}
	default:
		return V2WorkerReport{}, errors.New("V2 worker reported an unknown outcome")
	}
	return report, nil
}
