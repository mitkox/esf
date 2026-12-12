package factory

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/mitkox/esf/internal/evidence"
	"github.com/mitkox/esf/internal/repository"
	"github.com/mitkox/esf/internal/sandbox"
	"github.com/mitkox/esf/internal/spec"
)

// Follow the entire dependency chain before projecting onto one repository.
// A local predecessor may be reachable only through another repository.
func orderRepoAncestors(graph []spec.Task, task spec.Task) []string {
	selected := make(map[string]bool, len(task.Ancestors))
	for _, id := range task.Ancestors {
		selected[id] = true
	}
	var ids []string
	for _, prior := range graph {
		if prior.Repository == task.Repository && selected[prior.ID] {
			ids = append(ids, prior.ID)
		}
	}
	return ids
}

type orderBuildSource struct{ Dir, Base, Tree string }
type orderBuildInput struct{ Repositories map[string]orderBuildSource }
type orderPackage struct{ PackageDigest string }
type orderProbe struct{ ID, Check, FixtureDigest string }
type orderProbeInput struct {
	TargetCubeID, Challenge string
	Manifest                map[string]string
	Checks                  []orderProbe
}
type orderMeasurement struct {
	ID, Check, Actual, Unit                   string
	PackageDigest, FixtureDigest, ProofDigest string
}
type orderProbeReport struct {
	TargetCubeID, Challenge string
	Observations            []orderMeasurement
}

type orderQualification struct {
	orderBuildInput
	SourceDigests                                  map[string]string
	BuilderCubeID, TargetCubeID, VerifierCubeID    string
	BuilderDigest, InstallerDigest, VerifierDigest string
	PackageDigest, Challenge                       string
}

func matchesOrderTask(graph []spec.Task, task spec.Task, delta repository.OrderDelta) bool {
	return orderName.MatchString(task.Repository) && delta.ItemID == task.ID && slices.Equal(delta.AllowedPaths, task.Paths) && slices.Equal(delta.DependsOn, orderRepoAncestors(graph, task))
}
func orderBuildInputs(graph []spec.Task, changes map[string]repository.OrderDelta) (map[string][]repository.OrderDelta, error) {
	inputs := map[string][]repository.OrderDelta{}
	if len(graph) == 0 || len(graph) != len(changes) {
		return nil, errors.New("incomplete order change set")
	}
	for _, task := range graph {
		delta, ok := changes[task.ID]
		if !ok || !matchesOrderTask(graph, task, delta) {
			return nil, errors.New("order delta does not match the authorized graph")
		}
		inputs[task.Repository] = append(inputs[task.Repository], delta)
	}
	return inputs, nil
}

func (d *OrderDesk) orderProbes(obligations []orderObligation) ([]orderProbe, error) {
	var checks []orderProbe
	seen := map[string]bool{}
	for _, o := range obligations {
		if !orderName.MatchString(o.ID) || seen[o.ID] {
			return nil, errors.New("invalid or duplicate obligation")
		}
		seen[o.ID] = true
		if o.ManualRole != "" {
			continue
		}
		check := d.policy.Catalog.Checks[o.Check]
		if check.ManualRole != "" || strings.TrimSpace(check.Expected) == "" || strings.TrimSpace(check.Unit) == "" || d.validateCheck(check) != nil {
			return nil, fmt.Errorf("%s: invalid automated check", o.ID)
		}
		checks = append(checks, orderProbe{o.ID, o.Check, check.FixtureDigest})
	}
	if len(checks) == 0 {
		return nil, errors.New("no automated order checks")
	}
	return checks, nil
}

// qualify never grants readiness. It returns an unsigned candidate, including
// failed and omitted measurements, for the coordinator's independent checks.
// Operational failures, contradictory bindings or cleanup errors invalidate
// the whole attempt.
func (d *OrderDesk) qualify(ctx context.Context, runtime *Runtime, s WorkOrder, changes map[string]repository.OrderDelta) (evidence.OrderCandidate, error) {
	var empty evidence.OrderCandidate
	inputs, err := orderBuildInputs(s.Draft.Graph, changes)
	if err != nil {
		return empty, err
	}
	obligations := d.obligations(s)
	checks, err := d.orderProbes(obligations)
	if err != nil {
		return empty, err
	}

	r := d.policy.Runtime
	q := orderQualification{BuilderDigest: r.Builder.Digest, InstallerDigest: r.Installer.Digest, VerifierDigest: r.Verifier.Digest, Challenge: rand.Text()}
	q.Repositories = map[string]orderBuildSource{}
	q.SourceDigests = map[string]string{}
	candidate := evidence.OrderCandidate{Manifest: map[string]string{}}
	size := s.Run.OutputBytes
	attach := func(name string, data []byte) error {
		size += len(data)
		if size > orderExportBytes {
			return errors.New("order attachments exceed export limit")
		}
		hash, err := d.storeBlob(s.ID, data)
		if err != nil {
			return err
		}
		candidate.Manifest[name] = hash
		return nil
	}
	err = d.withCube(ctx, runtime.Provider, s.ID, "builder", func(ctx context.Context, sb sandbox.Sandbox) error {
		q.BuilderCubeID = sb.ID()
		for _, id := range slices.Sorted(maps.Keys(inputs)) {
			repo := d.policy.Repositories[id]
			req := repository.Request{Kind: repository.SourceRemote, URL: repo.Source, Revision: repo.Base, DestDir: "/workspace/repo-" + id}
			baseline, err := runtime.Repos.Prepare(ctx, sb, req)
			if err != nil || baseline.SHA != repo.Base || baseline.Status != "" {
				return fmt.Errorf("%s: cannot prepare approved base", id)
			}
			combined, err := repository.StageOrder(ctx, sb, req.DestDir, repo.Base, inputs[id])
			if err != nil {
				return fmt.Errorf("%s: %w", id, err)
			}
			q.SourceDigests[id] = digestOfBytes(combined.Patch)
			q.Repositories[id] = orderBuildSource{req.DestDir, repo.Base, combined.OutputTree}
			if err = attach("source-"+id+".patch", combined.Patch); err != nil {
				return err
			}
		}
		raw, err := r.Builder.run(ctx, sb, q.orderBuildInput)
		if err != nil {
			return err
		}
		var pkg orderPackage
		if !orderProgramOutput(raw, &pkg) || !evidenceDigestShapePattern.MatchString(pkg.PackageDigest) {
			return errors.New("builder did not identify one package")
		}
		q.PackageDigest = pkg.PackageDigest
		for _, name := range []string{"package.bin", "sbom.json", "provenance.json", "reproduction.json", "runbook.md", "rollback.md"} {
			data, err := orderReadArtifact(ctx, sb, name)
			if err != nil {
				return err
			}
			switch {
			case name == "package.bin":
				if digestOfBytes(data) != q.PackageDigest {
					return errors.New("builder package digest mismatch")
				}
			case strings.HasSuffix(name, ".json"):
				doc := bytes.TrimSpace(data)
				if !json.Valid(doc) || doc[0] != '{' || len(bytes.TrimSpace(doc[1:len(doc)-1])) == 0 {
					return fmt.Errorf("invalid order document %s", name)
				}
			case len(bytes.TrimSpace(data)) == 0:
				return fmt.Errorf("empty order document %s", name)
			}
			if err = attach(name, data); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return empty, err
	}
	transfer := func(ctx context.Context, sb sandbox.Sandbox, name string) error {
		digest := candidate.Manifest[name]
		data, err := d.blob(s, digest)
		if err != nil {
			return err
		}
		if err = sb.WriteFile(ctx, "/workspace/"+name, data); err != nil || orderArtifactDigest(ctx, sb, name) != digest {
			return fmt.Errorf("unverified transfer of %s", name)
		}
		return nil
	}
	err = d.withCube(ctx, runtime.Provider, s.ID, "target", func(ctx context.Context, target sandbox.Sandbox) error {
		q.TargetCubeID = target.ID()
		if q.TargetCubeID == q.BuilderCubeID {
			return errors.New("target reused the builder")
		}
		if err := transfer(ctx, target, "package.bin"); err != nil {
			return err
		}
		// A successful installation is only a prerequisite for observing the
		// service. The target supplies neither the verdict nor the observer URL.
		if _, err := r.Installer.run(ctx, target, orderPackage{q.PackageDigest}); err != nil {
			return err
		}
		return d.withCube(ctx, runtime.Provider, s.ID, "verifier", func(ctx context.Context, sb sandbox.Sandbox) error {
			q.VerifierCubeID = sb.ID()
			if sb.ID() == target.ID() || sb.ID() == q.BuilderCubeID {
				return errors.New("order verifier is not independent")
			}
			for _, name := range slices.Sorted(maps.Keys(candidate.Manifest)) {
				if err := transfer(ctx, sb, name); err != nil {
					return err
				}
			}
			request := orderProbeInput{q.TargetCubeID, q.Challenge, candidate.Manifest, checks}
			raw, err := r.Verifier.run(ctx, sb, request)
			if err != nil {
				return err
			}
			var report orderProbeReport
			if !orderProgramOutput(raw, &report) || report.Challenge != q.Challenge || report.TargetCubeID != q.TargetCubeID {
				return errors.New("invalid or stale order observations")
			}
			candidate.Results, err = d.orderResults(ctx, sb, obligations, report, q.PackageDigest, attach)
			return err
		})
	})
	if err != nil {
		return empty, err
	}
	if err = ctx.Err(); err != nil {
		return empty, err
	}
	candidate.Details = orderJSON(q)
	return candidate, nil
}

func (d *OrderDesk) orderResults(ctx context.Context, sb sandbox.Sandbox, obligations []orderObligation, report orderProbeReport, pkg string, attach func(string, []byte) error) ([]evidence.OrderResult, error) {
	observed := map[string]orderMeasurement{}
	for _, row := range report.Observations {
		if _, exists := observed[row.ID]; exists {
			return nil, errors.New("repeated order observation")
		}
		observed[row.ID] = row
	}
	var results []evidence.OrderResult
	for _, o := range obligations {
		r := evidence.OrderResult{ID: o.ID, Status: "MISSING"}
		details := measuredValue{PackageDigest: pkg}
		if o.ManualRole != "" {
			r.Status = "PENDING_HUMAN"
		} else if row, ok := observed[o.ID]; ok {
			delete(observed, o.ID)
			check := d.policy.Catalog.Checks[o.Check]
			if row.Check != o.Check || row.PackageDigest != pkg || row.FixtureDigest != check.FixtureDigest ||
				strings.TrimSpace(row.Actual) == "" || strings.TrimSpace(row.Unit) == "" {
				return nil, fmt.Errorf("%s: unbound or incomplete order observation", o.ID)
			}
			r.Proof = "proof-" + o.ID + ".bin"
			for _, file := range []struct{ name, digest string }{{"fixture-" + o.ID + ".bin", check.FixtureDigest}, {r.Proof, row.ProofDigest}} {
				data, err := orderReadArtifact(ctx, sb, file.name)
				if err != nil || digestOfBytes(data) != file.digest {
					return nil, fmt.Errorf("%s: missing or altered %s", o.ID, file.name)
				}
				if err = attach(file.name, data); err != nil {
					return nil, err
				}
			}
			details.ProofDigest = row.ProofDigest
			details.Actual, details.Unit = row.Actual, row.Unit
			details.FixtureDigest, details.ToolDigest = check.FixtureDigest, check.ToolDigest
			r.Status = "FAIL"
			if row.Actual == check.Expected && row.Unit == check.Unit {
				r.Status = "PASS"
			}
		}
		r.Details = orderJSON(details)
		results = append(results, r)
	}
	if len(observed) != 0 {
		return nil, errors.New("unexpected order observation")
	}
	return results, nil
}

// Require one unambiguous schema, including the spelling of field names.
// Go's JSON decoder alone accepts repeated keys and case-folded aliases.
func orderProgramOutput(raw string, dst any) bool {
	canonical, err := evidence.Canonicalize([]byte(raw))
	if err != nil || decodeOrder(canonical, dst) != nil {
		return false
	}
	encoded, err := evidence.Canonicalize(orderJSON(dst))
	return err == nil && bytes.Equal(canonical, encoded)
}

// Names come only from the fixed output contract or a validated obligation.
// Bound guest files before reading and verify the bytes after transfer.
func orderArtifactDigest(ctx context.Context, sb sandbox.Sandbox, name string) string {
	result, err := sb.Execute(ctx, sandbox.Command{Argv: []string{"sh", "-ec", `test -f "$1" && test ! -L "$1" && test -s "$1" && test "$(stat -c %s "$1")" -le 134217728 && sha256sum < "$1"`, "sh", "/workspace/" + name}})
	if err != nil || !result.Succeeded() {
		return ""
	}
	return "sha256:" + strings.TrimSuffix(result.Stdout, "  -\n")
}

func orderReadArtifact(ctx context.Context, sb sandbox.Sandbox, name string) ([]byte, error) {
	digest := orderArtifactDigest(ctx, sb, name)
	if !evidenceDigestShapePattern.MatchString(digest) {
		return nil, fmt.Errorf("missing or invalid order artifact %s", name)
	}
	data, err := sb.ReadFile(ctx, "/workspace/"+name)
	if err != nil || digestOfBytes(data) != digest {
		return nil, fmt.Errorf("order artifact %s failed integrity check", name)
	}
	return data, nil
}
