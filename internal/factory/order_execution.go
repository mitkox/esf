package factory

import (
	"context"
	"encoding/json"
	"errors"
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
