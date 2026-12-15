package factory

import (
	"context"
	"errors"
	"os"
	"slices"
	"time"

	"github.com/mitkox/esf/internal/chat"
	"github.com/mitkox/esf/internal/sandbox"
	"github.com/mitkox/esf/internal/spec"
)

// A sample checkpoint is a typed observation effect: no patch, a pinned probe,
// and an output bound to the confirmed producer tree and the approved fixture.
// Changing any producer input retires the sample and the decision that approved
// it, so a dependent task cannot start on an older sample.

const v2SampleSchema = "esf/order/sample/v2"

// V2SampleProbeRequest is the trusted probe input. It never enters a worker
// packet: it carries the approved fixture digest and the confirmed producer
// tree, both private to trusted staging.
type V2SampleProbeRequest struct {
	Order, Checkpoint, Task, Repository, Base string
	ProducerTree, Fixture, Probe              string
	Inputs                                    map[string]string `json:"inputs,omitempty"`
}

// V2SampleProbeResult is one produced sample's digest. A probe may not relabel
// the tree or fixture it was given.
type V2SampleProbeResult struct {
	Sample       string `json:"sample"`
	Fixture      string `json:"fixture"`
	ProducerTree string `json:"producer_tree"`
	Probe        string `json:"probe"`
}

// V2SampleProbe is the pinned sample generator. Tests use a fake peer; the
// sandbox implementation below runs the operator-pinned program.
type V2SampleProbe interface {
	V2ProbeSample(ctx context.Context, req V2SampleProbeRequest) (V2SampleProbeResult, error)
}

// V2PinnedSampleProbe runs one OrderProgram in trusted staging. The program
// receives the bounded request on stdin; only its stdout digest is retained.
type V2PinnedSampleProbe struct {
	Sandbox sandbox.Sandbox
	Program OrderProgram
}

func (p V2PinnedSampleProbe) V2ProbeSample(ctx context.Context, req V2SampleProbeRequest) (V2SampleProbeResult, error) {
	if err := p.Program.verify(ctx, p.Sandbox); err != nil {
		return V2SampleProbeResult{}, errors.New("sample probe integrity check failed")
	}
	out, err := p.Program.run(ctx, p.Sandbox, req)
	if err != nil {
		return V2SampleProbeResult{}, errors.New("sample probe failed")
	}
	result := V2SampleProbeResult{
		Sample: digestOfBytes([]byte(out)), Fixture: req.Fixture,
		ProducerTree: req.ProducerTree, Probe: p.Program.Digest,
	}
	if !evidenceDigestShapePattern.MatchString(result.Sample) || (req.Probe != "" && req.Probe != result.Probe) {
		return V2SampleProbeResult{}, errors.New("sample probe returned an unbound output")
	}
	return result, nil
}

// V2SampleRecord binds one produced sample to its exact order, checkpoint,
// producer tree, approved fixture and confirmed prerequisite outputs.
type V2SampleRecord struct {
	Schema       string            `json:"schema"`
	Order        string            `json:"order"`
	Checkpoint   string            `json:"checkpoint"`
	Task         string            `json:"task"`
	Repository   string            `json:"repository"`
	Base         string            `json:"base"`
	Sample       string            `json:"sample"`
	Fixture      string            `json:"fixture"`
	ProducerTree string            `json:"producer_tree"`
	Probe        string            `json:"probe"`
	Inputs       map[string]string `json:"inputs,omitempty"`
	ProducedAt   time.Time         `json:"produced_at"`
	Retired      string            `json:"retired,omitempty"`
}

func (r V2SampleRecord) valid() error {
	if r.Schema != v2SampleSchema || !orderName.MatchString(r.Checkpoint) || !orderName.MatchString(r.Task) ||
		!evidenceDigestShapePattern.MatchString(r.Sample) || !evidenceDigestShapePattern.MatchString(r.Fixture) ||
		!evidenceDigestShapePattern.MatchString(r.ProducerTree) || !evidenceDigestShapePattern.MatchString(r.Probe) {
		return errors.New("invalid V2 sample record")
	}
	return nil
}

func (r V2SampleRecord) subject() V2CheckpointSubject {
	return V2CheckpointSubject{Checkpoint: r.Checkpoint, Sample: r.Sample, Producer: r.ProducerTree, Fixture: r.Fixture}
}

// v2BoundTree turns a Git tree ID into the digest-shaped producer identity a
// checkpoint decision binds. The raw tree ID stays inside trusted staging.
func v2BoundTree(tree string) string {
	return digestOf([]string{"esf/order/sample/producer", tree})
}

// V2SampleSubject returns the exact checkpoint decision subject the current
// sample supports. Routing it is U7's decision path.
func (d *V2Desk) V2SampleSubject(id, checkpoint string) (V2CheckpointSubject, error) {
	order, _, err := d.Load(id)
	if err != nil {
		return V2CheckpointSubject{}, err
	}
	if _, err = v2AttemptProposal(order); err != nil {
		return V2CheckpointSubject{}, err
	}
	state, err := v2ExecutionState(&order)
	if err != nil {
		return V2CheckpointSubject{}, err
	}
	record, ok := state.Samples[checkpoint]
	if !ok || record.Retired != "" {
		return V2CheckpointSubject{}, errors.New("V2 checkpoint has no current sample")
	}
	if err = record.valid(); err != nil {
		return V2CheckpointSubject{}, err
	}
	return record.subject(), nil
}

// V2CheckpointReady reports whether a sample checkpoint has a current sample
// and a completed approval bound to exactly that sample.
func (d *V2Desk) V2CheckpointReady(id, checkpoint string) (bool, V2SampleRecord, error) {
	order, _, err := d.Load(id)
	if err != nil {
		return false, V2SampleRecord{}, err
	}
	proposal, err := v2AttemptProposal(order)
	if err != nil {
		return false, V2SampleRecord{}, err
	}
	grant, err := v2CurrentGrant(order, d.Now())
	if err != nil {
		return false, V2SampleRecord{}, err
	}
	state, err := v2ExecutionState(&order)
	if err != nil {
		return false, V2SampleRecord{}, err
	}
	record, ok := state.Samples[checkpoint]
	if !ok || record.Retired != "" {
		return false, V2SampleRecord{}, nil
	}
	var decisions V2DecisionState
	if err = order.Unit(v2DecisionUnit, &decisions); err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, record, err
	}
	decisions.init()
	return v2CheckpointApproved(state, decisions, checkpoint, proposal.Frozen.Digest, grant.ScopeRevision, order.Generation), record, nil
}

// v2CheckpointApproved requires an unretired sample plus a resolved,
// unretired checkpoint assignment for exactly that sample and no pending
// correction against it.
func v2CheckpointApproved(state V2ExecutionState, decisions V2DecisionState, checkpoint, scopeDigest string, scopeRevision, generation uint64) bool {
	record, ok := state.Samples[checkpoint]
	if !ok || record.Retired != "" {
		return false
	}
	subject := record.subject()
	for _, correction := range decisions.Corrections {
		if correction.Pending && correction.Checkpoint == checkpoint {
			return false
		}
	}
	for key, packet := range decisions.Presentations {
		if packet.Checkpoint == nil || *packet.Checkpoint != subject || key != packet.SubjectDigest {
			continue
		}
		// An approval binds one scope revision and generation. A newer scope or
		// generation needs a fresh sample and a fresh owner response.
		if packet.ScopeDigest != scopeDigest || packet.ScopeRevision != scopeRevision || packet.Generation != generation {
			continue
		}
		for _, assignment := range decisions.Assignments {
			if assignment.SubjectDigest != key || assignment.Purpose != chat.V2DecisionCheckpoint {
				continue
			}
			// Approval closes the subject with Retired "approved" while keeping
			// Resolved true. A correction or a sample retirement also resolves
			// the assignment but names a different reason.
			if assignment.Resolved && assignment.Blocked == "" && (assignment.Retired == "" || assignment.Retired == "approved") {
				return true
			}
		}
	}
	return false
}

// v2RetireStaleSamples drops every sample whose confirmed inputs changed.
// It retires the matching checkpoint decisions so an old approval cannot
// release a dependent task.
func v2RetireStaleSamples(state *V2ExecutionState, decisions *V2DecisionState, at time.Time) []string {
	keys := make([]string, 0, len(state.Samples))
	for checkpoint := range state.Samples {
		keys = append(keys, checkpoint)
	}
	slices.Sort(keys)
	var retired []string
	for _, checkpoint := range keys {
		record := state.Samples[checkpoint]
		stale := false
		for task, digest := range record.Inputs {
			output, ok := state.Outputs[task]
			if !ok || v2OutputDigest(output) != digest {
				stale = true
				break
			}
		}
		if !stale {
			continue
		}
		v2RetireSample(state, decisions, record, "producer-changed", at)
		retired = append(retired, checkpoint)
	}
	return retired
}

// v2RetireSample removes one sample and retires every decision subject for its
// checkpoint, including challenges, invitations and the open hold.
func v2RetireSample(state *V2ExecutionState, decisions *V2DecisionState, record V2SampleRecord, reason string, at time.Time) {
	delete(state.Samples, record.Checkpoint)
	record.Retired = reason
	state.RetiredSamples = append(state.RetiredSamples, record)
	if len(state.RetiredSamples) > 16 {
		state.RetiredSamples = state.RetiredSamples[len(state.RetiredSamples)-16:]
	}
	for key, packet := range decisions.Presentations {
		if packet.Checkpoint == nil || packet.Checkpoint.Checkpoint != record.Checkpoint {
			continue
		}
		for id, assignment := range decisions.Assignments {
			if assignment.SubjectDigest != key {
				continue
			}
			if assignment.Retired == "" {
				assignment.Retired = reason
			}
			assignment.Resolved = false
			assignment.Updated = at
			decisions.Assignments[id] = assignment
		}
		for id, delivery := range decisions.Deliveries {
			if delivery.SubjectDigest == key && delivery.Retired == "" {
				delivery.Retired = reason
				decisions.Deliveries[id] = delivery
			}
		}
		for nonce, challenge := range decisions.Challenges {
			if challenge.Binding.SubjectDigest == key {
				delete(decisions.Challenges, nonce)
			}
		}
		delete(decisions.Opens, key)
	}
}

// v2TaskSampleRequest builds the trusted probe input for one sample attempt.
// The packet sees none of these fields.
func (d *V2Desk) v2TaskSampleRequest(order V2Order, proposal V2ProposalState, task spec.V2Task, attempt V2Attempt, state V2ExecutionState) (V2SampleProbeRequest, error) {
	checkpoint, ok := v2TaskCheckpoint(proposal.Frozen, task.ID)
	if !ok {
		return V2SampleProbeRequest{}, errors.New("V2 sample task has no checkpoint")
	}
	fixture := v2SampleFixture(proposal.Frozen, task)
	if !evidenceDigestShapePattern.MatchString(fixture) {
		return V2SampleProbeRequest{}, errors.New("V2 sample checkpoint has no approved fixture")
	}
	probe := d.policy.Runtime.SampleProbe.Digest
	if !evidenceDigestShapePattern.MatchString(probe) {
		return V2SampleProbeRequest{}, errors.New("V2 sample probe is not pinned")
	}
	return V2SampleProbeRequest{
		Order: order.ID, Checkpoint: checkpoint.ID, Task: task.ID, Repository: task.Repository,
		Base: attempt.Base, ProducerTree: attempt.InputTree, Fixture: fixture, Probe: probe,
		Inputs: v2SampleInputs(task, state),
	}, nil
}
