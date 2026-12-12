package evidence

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io/fs"
	"regexp"
	"slices"
	"strings"
)

// These are the fields of the signed scope and candidate needed to derive
// the review contract. Never use a worker-supplied list of required files or
// a worker-supplied threshold as the authority for a pass.
type orderCheck struct {
	Expected, Unit, FixtureDigest, ToolDigest string
	ManualRole, Rubric, ReturnFor             string
	Mandatory                                 bool
}
type orderTask struct {
	ID, Repository  string
	Criteria, Paths []string
}
type orderPlan struct {
	BuilderDigest, InstallerDigest, VerifierDigest string
	Draft                                          struct {
		Criteria []json.RawMessage
		Graph    []orderTask
	}
	Repositories map[string]struct{ Base string }
	Options      map[string]string
	Checks       map[string]orderCheck
	Feedback     []json.RawMessage
}
type orderPackage struct {
	Repositories                                   map[string]struct{ Base, Tree string }
	SourceDigests                                  map[string]string
	BuilderCubeID, TargetCubeID, VerifierCubeID    string
	BuilderDigest, InstallerDigest, VerifierDigest string
	PackageDigest, Challenge                       string
}
type orderReading struct{ Actual, Unit, FixtureDigest, PackageDigest, ToolDigest, ProofDigest string }

var orderID = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,95}$`)

func (plan orderPlan) requirements(scope OrderScope, active map[string]OrderCondition) (map[string]orderCheck, error) {
	checks := map[string]orderCheck{}
	used := map[string]bool{}
	if len(plan.Draft.Criteria) != len(scope.Criteria) {
		return nil, fmt.Errorf("%w: incomplete scope criteria", ErrInvalidBundle)
	}
	for i, row := range scope.Criteria {
		var criterion struct {
			ID, Check, Expected, Unit string
			Items                     []string
		}
		if !bytes.Equal(plan.Draft.Criteria[i], row.Details) || json.Unmarshal(row.Details, &criterion) != nil || criterion.ID != row.ID {
			return nil, fmt.Errorf("%w: criterion differs from frozen draft", ErrInvalidBundle)
		}
		check, ok := plan.Checks[criterion.Check]
		if !ok || criterion.Check == "" || len(criterion.Items) == 0 || row.Manual != (check.ManualRole != "") || criterion.Expected != check.Expected || criterion.Unit != check.Unit || row.Manual && strings.TrimSpace(check.Rubric) == "" {
			return nil, fmt.Errorf("%w: criterion differs from approved check", ErrInvalidBundle)
		}
		for _, id := range criterion.Items {
			if !slices.ContainsFunc(plan.Draft.Graph, func(t orderTask) bool { return t.ID == id && slices.Contains(t.Criteria, row.ID) }) {
				return nil, fmt.Errorf("%w: criterion has no matching task", ErrInvalidBundle)
			}
		}
		checks[row.ID], used[criterion.Check] = check, true
	}
	mandatory := false
	for name, check := range plan.Checks {
		if check.Mandatory {
			if !used[name] {
				return nil, fmt.Errorf("%w: missing mandatory check", ErrInvalidBundle)
			}
			mandatory = mandatory || check.ManualRole == ""
		}
	}
	if !mandatory {
		return nil, fmt.Errorf("%w: no mandatory automated check", ErrInvalidBundle)
	}

	// Active returns are authenticated by the prior receipt chain. Resolve
	// each option and manual rubric against the current signed mandate.
	for id, row := range active {
		if _, original := checks[id]; original {
			continue
		}
		var f struct{ ID, Text, Option, Check, Criterion, Item, ManualRole, Rubric string }
		if json.Unmarshal(row.Details, &f) != nil || f.ID != id || strings.TrimSpace(f.Text) == "" || row.Manual != (f.ManualRole != "") ||
			!slices.ContainsFunc(scope.Criteria, func(c OrderCondition) bool { return c.ID == f.Criterion }) ||
			!slices.ContainsFunc(plan.Draft.Graph, func(t orderTask) bool { return t.ID == f.Item && slices.Contains(t.Criteria, f.Criterion) }) {
			return nil, fmt.Errorf("%w: unbound return condition", ErrInvalidBundle)
		}
		if row.Manual {
			for _, check := range plan.Checks {
				if f.Option == "" && f.Check == "" && check.ReturnFor == f.Criterion && check.ManualRole == f.ManualRole && check.Rubric == f.Rubric && strings.TrimSpace(f.Rubric) != "" {
					checks[id] = check
					break
				}
			}
		} else if check, ok := plan.Checks[f.Check]; ok && f.Check != "" && f.Option != "" && plan.Options[f.Option] == f.Check && check.ReturnFor == f.Criterion && check.ManualRole == "" {
			checks[id] = check
		}
		if _, ok := checks[id]; !ok {
			return nil, fmt.Errorf("%w: unapproved return check", ErrInvalidBundle)
		}
	}
	return checks, nil
}

// The coordinator authenticates isolation and metering at execution. The
// offline check ties the retained records to those same three distinct Cubes.
type orderCube struct {
	CubeID string `json:"cube_id"`
}
type orderPhase struct {
	Isolation struct{ Report orderCube }
	Usage     struct {
		Completion struct {
			Report struct {
				Request                   orderCube
				Cost, Integrity, Behavior string
			}
		}
	}
}

func (p orderPhase) bound(id string) bool {
	r := p.Usage.Completion.Report
	return id != "" && p.Isolation.Report.CubeID == id && r.Request.CubeID == id && r.Cost == "reconciled" && r.Integrity == "pass" && r.Behavior == "pass"
}

func (pkg orderPackage) checkExecution(raw []byte) (bool, error) {
	var audit struct {
		PolicyAdmitted *bool
		Qualification  map[string]orderPhase
		Risk           struct{ Tier string }
		Grant          []json.RawMessage
		ReservedMicros int64
	}
	if json.Unmarshal(raw, &audit) != nil || audit.PolicyAdmitted == nil || len(audit.Qualification) != 3 || len(audit.Grant) == 0 || audit.ReservedMicros <= 0 || audit.Risk.Tier == "" {
		return false, fmt.Errorf("%w: incomplete execution record", ErrInvalidBundle)
	}
	seen := map[string]bool{}
	for phase, id := range map[string]string{"builder": pkg.BuilderCubeID, "target": pkg.TargetCubeID, "verifier": pkg.VerifierCubeID} {
		if seen[id] || !audit.Qualification[phase].bound(id) {
			return false, fmt.Errorf("%w: unbound qualification phase", ErrInvalidBundle)
		}
		seen[id] = true
	}
	return *audit.PolicyAdmitted, nil
}

func (pkg orderPackage) checkSources(plan orderPlan, c OrderCandidate, files map[string][]byte, required map[string]bool) error {
	count := map[string]int{}
	for _, task := range plan.Draft.Graph {
		count[task.Repository]++
	}
	if len(count) == 0 || len(count) != len(pkg.Repositories) || len(count) != len(pkg.SourceDigests) {
		return fmt.Errorf("%w: incomplete repository assembly", ErrInvalidBundle)
	}
	for id := range count {
		src := pkg.Repositories[id]
		name := "source-" + id + ".patch"
		if !orderID.MatchString(id) || !commitPattern.MatchString(src.Base) || src.Base != plan.Repositories[id].Base || !commitPattern.MatchString(src.Tree) ||
			!bytes.HasPrefix(files[name], []byte("diff --git ")) || pkg.SourceDigests[id] != c.Manifest[name] {
			return fmt.Errorf("%w: unbound source patch", ErrInvalidBundle)
		}
		required[name] = true
	}
	for _, task := range plan.Draft.Graph {
		name := "attempt-" + task.ID + ".json"
		var attempt struct {
			Packet       string
			Observations map[string]orderPhase
			Delta        struct {
				ItemID, InputTree, OutputTree, PatchSHA256 string
				Paths, AllowedPaths                        []string
				Patch                                      []byte
			}
		}
		if !orderID.MatchString(task.ID) || required[name] || json.Unmarshal(files[name], &attempt) != nil || !digestPattern.MatchString(attempt.Packet) {
			return fmt.Errorf("%w: missing or invalid work attempt", ErrInvalidBundle)
		}
		required[name] = true
		agent := attempt.Observations["agent"]
		d := attempt.Delta
		if len(attempt.Observations) != 1 || !agent.bound(agent.Isolation.Report.CubeID) || d.ItemID != task.ID || len(d.Paths) == 0 || !slices.Equal(d.AllowedPaths, task.Paths) ||
			!commitPattern.MatchString(d.InputTree) || !commitPattern.MatchString(d.OutputTree) || d.InputTree == d.OutputTree ||
			!bytes.HasPrefix(d.Patch, []byte("diff --git ")) || digestOfBytes(d.Patch) != "sha256:"+d.PatchSHA256 {
			return fmt.Errorf("%w: unbound work attempt", ErrInvalidBundle)
		}
		for _, path := range d.Paths {
			if !fs.ValidPath(path) || path == "." || !slices.ContainsFunc(task.Paths, func(root string) bool { return path == root || strings.HasPrefix(path, root+"/") }) {
				return fmt.Errorf("%w: change outside approved paths", ErrInvalidBundle)
			}
		}
		// With siblings, the combined tree can legitimately differ from each
		// individual task's output. Git replay is performed by the builder.
		if count[task.Repository] == 1 && (pkg.Repositories[task.Repository].Tree != d.OutputTree || pkg.SourceDigests[task.Repository] != "sha256:"+d.PatchSHA256) {
			return fmt.Errorf("%w: assembly differs from captured change", ErrInvalidBundle)
		}
	}
	return nil
}

func (pkg orderPackage) checkReading(row OrderResult, check orderCheck, manifest map[string]string, required map[string]bool) error {
	var v orderReading
	if !orderID.MatchString(row.ID) || json.Unmarshal(row.Details, &v) != nil || v.PackageDigest != pkg.PackageDigest {
		return fmt.Errorf("%w: unbound observation", ErrInvalidBundle)
	}
	// Signed rows must have the coordinator's exact field names. The JSON
	// decoder alone accepts "Actual" and "actual" together, last value wins.
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	canonical, err := Canonicalize(raw)
	if err != nil || !bytes.Equal(canonical, row.Details) {
		return fmt.Errorf("%w: ambiguous observation", ErrInvalidBundle)
	}
	if check.ManualRole != "" || row.Status == "MISSING" {
		if row.Proof != "" || v != (orderReading{PackageDigest: pkg.PackageDigest}) {
			return fmt.Errorf("%w: unexpected measurement", ErrInvalidBundle)
		}
		return nil
	}
	proof, fixture := "proof-"+row.ID+".bin", "fixture-"+row.ID+".bin"
	if row.Proof != proof || v.ProofDigest != manifest[proof] || !digestPattern.MatchString(v.ProofDigest) ||
		v.ToolDigest != pkg.VerifierDigest || v.ToolDigest != check.ToolDigest || v.FixtureDigest != check.FixtureDigest ||
		v.FixtureDigest != manifest[fixture] || !digestPattern.MatchString(v.FixtureDigest) ||
		strings.TrimSpace(v.Actual) == "" || strings.TrimSpace(v.Unit) == "" || strings.TrimSpace(check.Expected) == "" || strings.TrimSpace(check.Unit) == "" {
		return fmt.Errorf("%w: incomplete or mismatched observation proof", ErrInvalidBundle)
	}
	required[proof], required[fixture] = true, true
	matches := v.Actual == check.Expected && v.Unit == check.Unit
	if row.Status == "PASS" && !matches || row.Status == "FAIL" && matches {
		return fmt.Errorf("%w: status contradicts approved measurement", ErrInvalidBundle)
	}
	return nil
}

// A policy hold is valid negative evidence. Return the signed admission
// outcome separately from malformed or incomplete packets.
func verifyOrderContract(scope OrderScope, c OrderCandidate, active map[string]OrderCondition, files map[string][]byte) (bool, error) {
	var plan orderPlan
	var pkg orderPackage
	if json.Unmarshal(scope.Details, &plan) != nil || json.Unmarshal(c.Details, &pkg) != nil || pkg.PackageDigest != c.Manifest["package.bin"] ||
		!digestPattern.MatchString(pkg.PackageDigest) || !digestPattern.MatchString(pkg.BuilderDigest) || !digestPattern.MatchString(pkg.InstallerDigest) ||
		!digestPattern.MatchString(pkg.VerifierDigest) || strings.TrimSpace(pkg.Challenge) == "" {
		return false, fmt.Errorf("%w: missing qualification or package identity", ErrInvalidBundle)
	}
	if pkg.BuilderDigest != plan.BuilderDigest || pkg.InstallerDigest != plan.InstallerDigest || pkg.VerifierDigest != plan.VerifierDigest {
		return false, fmt.Errorf("%w: qualification programs differ from approved scope", ErrInvalidBundle)
	}
	checks, err := plan.requirements(scope, active)
	if err != nil {
		return false, err
	}
	// Feedback already present when this revision was frozen must still be
	// in the signed history, including any superseded rows.
	for _, prior := range plan.Feedback {
		if !slices.ContainsFunc(c.Returns, func(row OrderCondition) bool { return bytes.Equal(prior, row.Details) }) {
			return false, fmt.Errorf("%w: missing confirmed feedback", ErrInvalidBundle)
		}
	}
	required := map[string]bool{"package.bin": true, "execution.json": true, "runbook.md": true, "rollback.md": true}
	for _, name := range []string{"sbom.json", "provenance.json", "reproduction.json"} {
		doc := bytes.TrimSpace(files[name])
		if !json.Valid(doc) || doc[0] != '{' || len(bytes.TrimSpace(doc[1:len(doc)-1])) == 0 {
			return false, fmt.Errorf("%w: incomplete package documents", ErrInvalidBundle)
		}
		required[name] = true
	}
	if err := pkg.checkSources(plan, c, files, required); err != nil {
		return false, err
	}
	for _, row := range c.Results {
		if err := pkg.checkReading(row, checks[row.ID], c.Manifest, required); err != nil {
			return false, err
		}
	}
	if len(files) != len(required) {
		return false, fmt.Errorf("%w: unexpected attachment set", ErrInvalidBundle)
	}
	for name := range required {
		if len(files[name]) == 0 || strings.HasSuffix(name, ".md") && len(bytes.TrimSpace(files[name])) == 0 {
			return false, fmt.Errorf("%w: missing or empty attachment", ErrInvalidBundle)
		}
	}
	return pkg.checkExecution(files["execution.json"])
}
