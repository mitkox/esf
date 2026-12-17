package factory

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/mitkox/esf/internal/evidence"
	"github.com/mitkox/esf/internal/repository"
	"github.com/mitkox/esf/internal/sandbox"
	"github.com/mitkox/esf/internal/sandbox/cube"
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

// ── V2 qualification pipeline ───────────────────────────────────────────────
//
// The V2 verifier protocol under KTD8 turns one generation of authorized task
// captures into a sealed candidate. Four distinct, disposable guests run in
// the fixed scope order:
//
//	builder   builds the exact installable bytes from the approved KTD3
//	          projection of the replayed sources and is destroyed afterwards
//	target    installs those exact bytes in a fresh guest and keeps serving
//	verifier  observes the running target without executing candidate code
//	capture   observes visible criteria from a separately administered browser
//	          and exports only a bounded, sanitized derivative
//
// Only a completed, ordered and cleaned phase set can seal. A sealed candidate
// with failed, missing or inconclusive measurements still verifies offline but
// is never ready. The pipeline never dispatches a repair, never writes a
// journal transition and never returns a candidate that VerifyOrderV2 rejects.
// The caller (U8 settlement or U10 workflow) commits the result.

const (
	orderV2QualifSchema             = "esf/order/qualification/v2"
	orderV2QualifMaxProjectionFiles = 4096
	orderV2QualifMaxProjectionBytes = 128 << 20
	orderV2QualifMaxDocuments       = 64
	orderV2QualifMaxObligations     = 256
	orderV2QualifMaxRawMediaBytes   = 256 << 20
	orderV2QualifMaxGuestSeconds    = 7200
)

var (
	// ErrOrderV2Qualification reports a V2 qualification input, transfer, phase
	// or sealed candidate that cannot be trusted. Evidence that verifies but
	// blocks readiness is returned as a sealed candidate instead.
	ErrOrderV2Qualification = errors.New("V2 qualification rejected")

	orderV2QualifToken  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:@#-]{0,255}$`)
	orderV2QualifName   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	orderV2QualifCommit = regexp.MustCompile(`^[0-9a-f]{40,64}$`)

	orderV2QualifPhaseOrder = map[string]int{
		evidence.OrderV2PhaseBuilder:  0,
		evidence.OrderV2PhaseTarget:   1,
		evidence.OrderV2PhaseVerifier: 2,
		evidence.OrderV2PhaseCapture:  3,
	}

	// orderV2QualifBuilderDocuments is the fixed supporting-document set the
	// builder program supplies with package.bin. The authorized scope must
	// require every one of them.
	orderV2QualifBuilderDocuments = []string{"sbom.json", "provenance.json", "reproduction.json", "runbook.md", "rollback.md"}

	orderV2QualifReservedPrefixes = []string{"source-", "attempt-", "proof-", "fixture-", "media-"}
)

// OrderV2QualifyPins pins the disposable guest template and every program a
// qualification may run. Every digest must equal the authorized scope.
type OrderV2QualifyPins struct {
	Template       string
	TimeoutSeconds int
	AllowOut       []string
	// BaseAllowOut is the split-profile builder/target allowlist: the full
	// qualification list with fixture destinations removed. Empty for legacy
	// profiles, where AllowOut remains the shared list for every phase.
	BaseAllowOut []string
	Builder      OrderProgram
	Installer    OrderProgram
	Verifier     OrderProgram
	Observer     OrderProgram
	Sanitizer    OrderProgram
}

// validate checks a complete profile-derived qualification pin set.
func (p OrderV2QualifyPins) validate() error {
	if strings.TrimSpace(p.Template) == "" || strings.TrimSpace(p.Template) != p.Template ||
		len(p.Template) > 256 || strings.ContainsAny(p.Template, " \t\r\n\x00") {
		return errors.New("qualification template pin is invalid")
	}
	if p.TimeoutSeconds < 1 || p.TimeoutSeconds > orderV2QualifMaxGuestSeconds {
		return errors.New("qualification timeout pin is invalid")
	}
	if len(p.AllowOut) == 0 || len(p.AllowOut) > 64 {
		return errors.New("qualification allowlist pin is missing")
	}
	if err := cube.ValidateAllowOut(p.AllowOut); err != nil {
		return fmt.Errorf("qualification allowlist pin is invalid: %w", err)
	}
	if len(p.BaseAllowOut) > 0 {
		if len(p.BaseAllowOut) > 64 {
			return errors.New("qualification base allowlist pin is oversized")
		}
		if err := cube.ValidateAllowOut(p.BaseAllowOut); err != nil {
			return fmt.Errorf("qualification base allowlist pin is invalid: %w", err)
		}
	}
	for name, program := range map[string]OrderProgram{
		"builder": p.Builder, "installer": p.Installer, "verifier": p.Verifier,
		"observer": p.Observer, "sanitizer": p.Sanitizer,
	} {
		if !strings.HasPrefix(program.Path, "/opt/") || path.Clean(program.Path) != program.Path ||
			strings.ContainsAny(program.Path, "\x00\r\n") || !orderV2QualifDigest(program.Digest) {
			return fmt.Errorf("qualification %s pin is missing or invalid", name)
		}
	}
	return nil
}

func (p OrderV2QualifyPins) phaseProgram(phase string) OrderProgram {
	switch phase {
	case evidence.OrderV2PhaseBuilder:
		return p.Builder
	case evidence.OrderV2PhaseTarget:
		return p.Installer
	case evidence.OrderV2PhaseVerifier:
		return p.Verifier
	case evidence.OrderV2PhaseCapture:
		return p.Observer
	}
	return OrderProgram{}
}

// OrderV2ProjectedFile is one permitted file in the builder's materialized
// KTD3 projection. Data is the exact approved content and Digest binds it.
type OrderV2ProjectedFile struct {
	Path   string
	Digest string
	Data   []byte
}

// OrderV2AssembledRepository is the trusted assembly output for one approved
// repository: the pinned base, the combined tree commit, the combined change
// and the materialized projection of the replayed sources. The builder never
// receives Git history, excluded paths, submodule content or a remote.
type OrderV2AssembledRepository struct {
	Base  string
	Tree  string
	Patch []byte
	Files []OrderV2ProjectedFile
}

// OrderV2AttemptCapture is one authorized final task capture together with the
// exact patch bytes that produced it.
type OrderV2AttemptCapture struct {
	Attempt evidence.OrderV2Attempt
	Patch   []byte
}

// OrderV2QualifyAuthorization is the current grant for this generation. Risk
// is evaluated against MaxRisk and Votes even when a product check fails. A
// negative value means the fact cannot be determined and holds the candidate.
type OrderV2QualifyAuthorization struct {
	MaxRisk        RiskTier
	Votes          int
	RepairAttempts int
}

// OrderV2QualifyInput is everything one V2 qualification run may use. The
// coordinator supplies the signed scope, the trusted assembly projection and
// captures, and the operator program pins; the untrusted worker report is
// never an input. The provider must implement V2GuardedProvider (for example
// through NewV2GuardedProvider); an unguarded provider is refused before any
// guest is created.
type OrderV2QualifyInput struct {
	OrderID         string
	Revision        uint64
	Generation      uint64
	PreviousReceipt string
	History         []evidence.OrderSeal
	Corrections     []evidence.OrderV2Correction
	Scope           evidence.OrderV2Scope
	// ScopeSeal is the pre-authorized scope seal. When zero the coordinator
	// signs the supplied scope with the V2 journal key.
	ScopeSeal         evidence.OrderSeal
	Repositories      map[string]OrderV2AssembledRepository
	Attempts          []OrderV2AttemptCapture
	Reuse             []evidence.OrderV2Reuse
	TrialInstructions []byte
	// EnvironmentManifests are the digest-bound slice environment manifests
	// delivered into target, verifier and capture guests. Legacy profiles leave
	// this empty.
	EnvironmentManifests []V2EnvironmentManifestFile
	Documents            map[string][]byte
	Pins                 OrderV2QualifyPins
	Authorization        OrderV2QualifyAuthorization
}

// OrderV2CandidateRef is the factory's addressable reference to one sealed
// qualification result. Every attachment, the candidate seal and the
// qualification record are addressable in the private V2 blob store.
type OrderV2CandidateRef struct {
	OrderID         string            `json:"order_id"`
	Revision        uint64            `json:"revision"`
	Generation      uint64            `json:"generation"`
	ScopeDigest     string            `json:"scope_digest"`
	CandidateDigest string            `json:"candidate_digest"`
	PackageDigest   string            `json:"package_digest"`
	Challenge       string            `json:"challenge"`
	Manifest        map[string]string `json:"manifest"`
	ProofManifest   map[string]string `json:"proof_manifest"`
	CandidateBlob   string            `json:"candidate_blob"`
	Record          string            `json:"record"`
}

// OrderV2QualifyDecision is the coordinator-facing recommendation. This
// pipeline only reports it; it never dispatches a repair or changes a stage.
type OrderV2QualifyDecision struct {
	Ready              bool         `json:"ready"`
	Hold               string       `json:"hold,omitempty"`
	NeedsAuthorization bool         `json:"needs_authorization,omitempty"`
	ReworkEligible     bool         `json:"rework_eligible,omitempty"`
	ProductVerified    bool         `json:"product_verified"`
	Risk               RiskDecision `json:"risk"`
}

// OrderV2Qualification is one complete qualification result. Bundle is ready
// for evidence.VerifyOrderV2; Decision says whether the coordinator may treat
// the candidate as ready.
type OrderV2Qualification struct {
	Ref       OrderV2CandidateRef
	Candidate evidence.OrderV2Candidate
	Bundle    evidence.OrderV2Bundle
	Verdict   evidence.OrderV2Verdict
	Decision  OrderV2QualifyDecision
}

type orderV2QualifRecord struct {
	Schema       string                                  `json:"schema"`
	Ref          OrderV2CandidateRef                     `json:"ref"`
	Decision     OrderV2QualifyDecision                  `json:"decision"`
	Results      []evidence.OrderV2Result                `json:"results"`
	Phases       map[string]evidence.OrderV2PhaseReceipt `json:"phases"`
	Media        []evidence.OrderV2MediaBinding          `json:"media,omitempty"`
	ChangedPaths []string                                `json:"changed_paths"`
	RawMedia     map[string]string                       `json:"raw_media,omitempty"`
}

type orderV2QualifChange struct {
	Before, After string
}

type orderV2QualifPlan struct {
	scope          evidence.OrderV2Scope
	scopeSeal      evidence.OrderSeal
	orderID        string
	generation     uint64
	previous       string
	history        []evidence.OrderSeal
	corrections    []evidence.OrderV2Correction
	reuse          []evidence.OrderV2Reuse
	pins           OrderV2QualifyPins
	programs       map[string]OrderProgram
	attempts       map[string]evidence.OrderV2Attempt
	attemptPatches map[string][]byte
	attemptChanges map[string][]orderV2QualifChange
	repositories   map[string]evidence.OrderV2CombinedTree
	repoPatches    map[string][]byte
	projections    map[string][]OrderV2ProjectedFile
	changedPaths   []string
	verifierChecks []orderV2QualifProbe
	captureChecks  []orderV2QualifProbe
	trialDocument  []byte
	environment    []V2EnvironmentManifestFile
	documents      map[string][]byte
	verifierFiles  []string
	authorization  OrderV2QualifyAuthorization
	guard          *V2CreateGuard
	policy         V2BudgetPolicy
	runID          string
	reserveMicros  int64
	challenge      string
	// funding pins the phase identity reserved by the coordinator prepare
	// activity. Nil uses the legacy library challenge-derived identity.
	funding map[string]v2QualifPhaseFunding
}

// v2QualifPhaseFunding names one prepared qualification phase reservation.
type v2QualifPhaseFunding struct {
	EffectID string
	Lease    string
	Micros   int64
}

type orderV2QualifBuildSource struct{ Dir, Base, Tree string }
type orderV2QualifBuildInput struct {
	Repositories map[string]orderV2QualifBuildSource
}
type orderV2QualifBuilt struct {
	Package       []byte
	PackageDigest string
	InputDigest   string
	Documents     map[string][]byte
}

type orderV2QualifProbe struct {
	ID, Check, FixtureDigest string
}
type orderV2QualifProbeInput struct {
	TargetCubeID, Challenge string
	Manifest                map[string]string
	Checks                  []orderV2QualifProbe
}
type orderV2QualifObservation struct {
	ID, Check, Actual, Unit, PackageDigest, FixtureDigest, ProofDigest string
	Status                                                             string
}
type orderV2QualifProbeReport struct {
	TargetCubeID, Challenge string
	Observations            []orderV2QualifObservation
}

type orderV2QualifCapture struct {
	ID, Check, FixtureDigest, RawFile, RawDigest, Actual, Unit, PackageDigest string
	Status                                                                    string
}
type orderV2QualifCaptureInput struct {
	TargetCubeID, Challenge string
	Manifest                map[string]string
	Checks                  []orderV2QualifProbe
}
type orderV2QualifCaptureReport struct {
	TargetCubeID, Challenge string
	Captures                []orderV2QualifCapture
}
type orderV2QualifSanitizeInput struct {
	Criterion, RawFile, RawDigest, Derivative string
}
type orderV2QualifSanitizeReport struct {
	Derivative, SanitizedDigest string
	Redactions                  int
}

type orderV2QualifMedia struct {
	ID         string
	Derivative string
	Sanitized  []byte
	Redactions int
}
type orderV2QualifSeen struct {
	ID, Check, Status, Actual, Unit string
	Fixture, RawProof, Proof        []byte
	Media                           *orderV2QualifMedia
}
type orderV2QualifPhaseRun struct {
	CubeID         string
	Started, Ended time.Time
}
type orderV2QualifAssembled struct {
	Attachments   map[string][]byte
	Manifest      map[string]string
	ProofManifest map[string]string
	Results       []evidence.OrderV2Result
	Media         []evidence.OrderV2MediaBinding
	RawMedia      map[string][]byte
}

// QualifyOrderV2 runs the complete KTD8 qualification pipeline for one
// authorized generation and returns the sealed candidate, the protected V2
// bundle, the factory reference and the coordinator-facing decision. The
// provider must implement V2GuardedProvider (for example through the
// factory-owned NewV2GuardedProvider wrapper) so every guest creation consumes
// a provider-side single-use claim; an unguarded provider is refused before
// any guest is created. Each qualification phase reserves a bounded share of
// the verification phase, claims its first-use right through V2CreationAdapter
// and settles the reservation after a confirmed teardown; the caller still
// commits the sealed candidate to the order journal.
func (d *V2Desk) QualifyOrderV2(ctx context.Context, provider sandbox.Provider, in OrderV2QualifyInput) (out OrderV2Qualification, err error) {
	if provider == nil || ctx.Err() != nil {
		return out, fmt.Errorf("%w: missing context or admitted V2 guest provider", ErrOrderV2Qualification)
	}
	plan, err := d.orderV2QualifPrepare(&in)
	if err != nil {
		return out, err
	}
	guard, err := v2CreateGuardFor(provider)
	if err != nil {
		return out, fmt.Errorf("%w: %v", ErrOrderV2Qualification, err)
	}
	policy, err := d.BudgetPolicy()
	if err != nil {
		return out, fmt.Errorf("%w: V2 qualification budget is unavailable: %v", ErrOrderV2Qualification, err)
	}
	challenge := rand.Text()
	plan.guard, plan.policy, plan.runID = guard, policy, challenge
	if plan.reserveMicros, err = d.v2QualifReservationMicros(plan, policy); err != nil {
		return out, fmt.Errorf("%w: %v", ErrOrderV2Qualification, err)
	}
	exec, err := orderV2QualifExecute(ctx, provider, plan, v2DeskQualifBackend{desk: d}, challenge)
	if err != nil {
		return out, err
	}
	built, phases, assembled := exec.Built, exec.Phases, exec.Assembled
	risk, admitted, riskHold := d.orderV2QualifRisk(plan)

	candidate := evidence.OrderV2Candidate{
		OrderID:           plan.orderID,
		Revision:          plan.scope.Revision,
		ScopeDigest:       plan.scopeSeal.Digest,
		Generation:        plan.generation,
		PreviousReceipt:   plan.previous,
		Challenge:         challenge,
		Attempts:          plan.attemptList(),
		Reuse:             plan.reuse,
		Repositories:      plan.repositories,
		Phases:            phases,
		PackageDigest:     built.PackageDigest,
		Manifest:          assembled.Manifest,
		ProofManifest:     assembled.ProofManifest,
		Results:           assembled.Results,
		Media:             assembled.Media,
		Corrections:       plan.correctionIDs(),
		TrialInstructions: digestOfBytes(plan.trialDocument),
	}
	seal, err := evidence.SealOrder(evidence.OrderKindCandidateV2, candidate, d.journal.key)
	if err != nil {
		return out, fmt.Errorf("%w: cannot seal candidate: %v", ErrOrderV2Qualification, err)
	}
	bundle := evidence.OrderV2Bundle{Scope: plan.scopeSeal, Candidate: seal, History: plan.history, Attachments: assembled.Attachments}
	verdict, err := evidence.VerifyOrderV2(bundle, evidence.OrderV2VerifyOptions{PublicKeys: []ed25519.PublicKey{d.journal.pub}})
	if err != nil {
		return out, fmt.Errorf("%w: sealed candidate does not verify: %v", ErrOrderV2Qualification, err)
	}
	decision := orderV2QualifDecision(plan, assembled.Results, verdict, risk, admitted, riskHold)

	for _, name := range slices.Sorted(maps.Keys(assembled.Attachments)) {
		digest, storeErr := d.StoreBlob(assembled.Attachments[name])
		if storeErr != nil {
			return out, fmt.Errorf("%w: cannot store %s: %v", ErrOrderV2Qualification, name, storeErr)
		}
		if digest != assembled.Manifest[name] {
			return out, fmt.Errorf("%w: stored %s digest differs from its manifest", ErrOrderV2Qualification, name)
		}
	}
	for criterion, raw := range assembled.RawMedia {
		digest, storeErr := d.StoreBlob(raw)
		if storeErr != nil {
			return out, fmt.Errorf("%w: cannot store private raw media: %v", ErrOrderV2Qualification, storeErr)
		}
		if digest != assembled.ProofManifest[criterion] {
			return out, fmt.Errorf("%w: stored raw media digest differs from its proof", ErrOrderV2Qualification)
		}
	}
	candidateBlob, err := d.StoreBlob(orderJSON(seal))
	if err != nil {
		return out, fmt.Errorf("%w: cannot store sealed candidate: %v", ErrOrderV2Qualification, err)
	}
	ref := OrderV2CandidateRef{
		OrderID: plan.orderID, Revision: plan.scope.Revision, Generation: plan.generation,
		ScopeDigest: plan.scopeSeal.Digest, CandidateDigest: seal.Digest, PackageDigest: built.PackageDigest,
		Challenge: challenge, Manifest: assembled.Manifest, ProofManifest: assembled.ProofManifest,
		CandidateBlob: candidateBlob,
	}
	rawMedia := map[string]string{}
	for criterion := range assembled.RawMedia {
		rawMedia[criterion] = assembled.ProofManifest[criterion]
	}
	record := orderV2QualifRecord{
		Schema: orderV2QualifSchema, Ref: ref, Decision: decision, Results: assembled.Results,
		Phases: phases, Media: assembled.Media, ChangedPaths: slices.Clone(plan.changedPaths), RawMedia: rawMedia,
	}
	recordDigest, err := d.StoreBlob(orderJSON(record))
	if err != nil {
		return out, fmt.Errorf("%w: cannot store qualification record: %v", ErrOrderV2Qualification, err)
	}
	ref.Record = recordDigest
	return OrderV2Qualification{Ref: ref, Candidate: candidate, Bundle: bundle, Verdict: verdict, Decision: decision}, nil
}

// v2QualifReservationMicros bounds one qualification guest's admission. The
// four qualification phases each reserve a quarter of the smallest approved
// verification/order/scope ceiling, so two concurrent guests (target and
// verifier) stay inside the phase while an empty or unreadable budget blocks
// qualification instead of silently creating unfunded guests.
func (d *V2Desk) v2QualifReservationMicros(plan *orderV2QualifPlan, policy V2BudgetPolicy) (int64, error) {
	ceiling := int64(0)
	for _, candidate := range []int64{
		policy.Phases[V2PhaseVerification],
		policy.orderCeiling(),
		plan.scope.Limits.SpendMicros,
	} {
		if candidate > 0 && (ceiling == 0 || candidate < ceiling) {
			ceiling = candidate
		}
	}
	if ceiling <= 0 {
		return 0, errors.New("qualification budget has no bounded verification ceiling")
	}
	if micros := ceiling / 4; micros > 0 {
		return micros, nil
	}
	return 1, nil
}

func (p *orderV2QualifPlan) phaseLease(phase string) string {
	digest := strings.TrimPrefix(digestOfBytes([]byte("qualification-lease\x00"+p.runID+"\x00"+phase)), "sha256:")
	return "qualification-" + digest[:24]
}

func (p *orderV2QualifPlan) phaseEffect(phase string) string {
	digest := strings.TrimPrefix(digestOfBytes([]byte("qualification-effect\x00"+p.runID+"\x00"+phase)), "sha256:")
	return "qualification-" + phase + "-" + digest[:16]
}

const orderV2EvidenceSealSchema = "esf.order-evidence/v1"

// orderV2QualifOpenSeal decodes one coordinator-signed subject. The desk path
// verifies the Ed25519 signature with the coordinator public key; the
// journal-free verification worker only has the digest-bound input mount, so it
// verifies the seal's self-digest and schema without inventing a trust key.
func orderV2QualifOpenSeal(seal evidence.OrderSeal, kind string, keys []ed25519.PublicKey, verify bool, out any) error {
	if verify {
		return evidence.VerifyOrderSeal(seal, kind, keys, out)
	}
	if seal.SchemaVersion != orderV2EvidenceSealSchema || seal.Kind != kind || seal.SignedAt.IsZero() ||
		len(seal.Payload) == 0 || !orderV2QualifDigest(seal.Digest) || len(seal.Signature) != ed25519.SignatureSize {
		return errors.New("invalid or incomplete order seal")
	}
	raw, err := evidence.Canonicalize(seal.Payload)
	if err != nil || digestOfBytes(raw) != seal.Digest {
		return errors.New("order seal payload differs from its digest")
	}
	if err = decodeOrder(raw, out); err != nil {
		return fmt.Errorf("malformed order seal payload: %w", err)
	}
	return nil
}

// orderV2QualifPrepare validates every authorized input before any guest is
// created. It derives the exact projection, capture, check and file sets the
// pipeline may use; nothing here trusts a worker summary.
func (d *V2Desk) orderV2QualifPrepare(in *OrderV2QualifyInput) (*orderV2QualifPlan, error) {
	return orderV2QualifPrepareWith(in, d, true)
}

// orderV2QualifPrepareWorker validates a reconstructed input inside the
// journal-free verification worker. The input arrived through the digest-bound
// coordinator manifest; no journal or signing key exists in this process.
func orderV2QualifPrepareWorker(in *OrderV2QualifyInput) (*orderV2QualifPlan, error) {
	return orderV2QualifPrepareWith(in, nil, false)
}

func orderV2QualifPrepareWith(in *OrderV2QualifyInput, d *V2Desk, verifySeals bool) (*orderV2QualifPlan, error) {
	if verifySeals {
		if d == nil || !d.Protected() {
			return nil, fmt.Errorf("%w: protected V2 mode is required", ErrOrderV2Qualification)
		}
		if len(d.journal.key) != ed25519.PrivateKeySize || len(d.journal.pub) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("%w: qualification requires the coordinator signing key", ErrOrderV2Qualification)
		}
	}
	if in == nil || !orderName.MatchString(in.OrderID) || in.Revision == 0 {
		return nil, fmt.Errorf("%w: incomplete order qualification identity", ErrOrderV2Qualification)
	}
	plan := &orderV2QualifPlan{
		orderID: in.OrderID, authorization: in.Authorization,
		pins:           in.Pins,
		programs:       map[string]OrderProgram{},
		attempts:       map[string]evidence.OrderV2Attempt{},
		repositories:   map[string]evidence.OrderV2CombinedTree{},
		repoPatches:    map[string][]byte{},
		projections:    map[string][]OrderV2ProjectedFile{},
		documents:      map[string][]byte{},
		attemptPatches: map[string][]byte{},
		attemptChanges: map[string][]orderV2QualifChange{},
	}
	if err := orderV2QualifScopeShape(in.Scope); err != nil {
		return nil, err
	}
	scope := in.Scope
	if scope.OrderID != in.OrderID || scope.Revision != in.Revision {
		return nil, fmt.Errorf("%w: supplied scope identity differs from the qualification request", ErrOrderV2Qualification)
	}
	if in.Pins.Template == "" || in.Pins.TimeoutSeconds <= 0 || in.Pins.TimeoutSeconds > orderV2QualifMaxGuestSeconds {
		return nil, fmt.Errorf("%w: invalid qualification guest settings", ErrOrderV2Qualification)
	}
	seenEnvironment := map[string]bool{}
	for _, file := range in.EnvironmentManifests {
		if !v2EnvironmentManifestValid(file) || seenEnvironment[file.GuestPath] {
			return nil, fmt.Errorf("%w: invalid or tampered environment manifest", ErrOrderV2Qualification)
		}
		seenEnvironment[file.GuestPath] = true
	}
	plan.environment = slices.Clone(in.EnvironmentManifests)
	captureRequired := slices.Contains(scope.Phases, evidence.OrderV2PhaseCapture)
	for _, program := range []struct {
		name string
		p    OrderProgram
	}{{"builder", in.Pins.Builder}, {"installer", in.Pins.Installer}, {"verifier", in.Pins.Verifier}, {"observer", in.Pins.Observer}, {"sanitizer", in.Pins.Sanitizer}} {
		optional := (program.name == "observer" || program.name == "sanitizer") && !captureRequired
		if optional && program.p.Path == "" {
			continue
		}
		if !strings.HasPrefix(program.p.Path, "/opt/") || path.Clean(program.p.Path) != program.p.Path ||
			!orderV2QualifDigest(program.p.Digest) {
			return nil, fmt.Errorf("%w: invalid or unpinned %s program", ErrOrderV2Qualification, program.name)
		}
	}
	if captureRequired && len(in.Pins.AllowOut) == 0 {
		return nil, fmt.Errorf("%w: visible capture needs an approved observation allowlist", ErrOrderV2Qualification)
	}

	// The authorized scope seal is the review subject. Reusing a persisted seal
	// proves the caller did not rewrite it at qualification time.
	switch {
	case !verifySeals && in.ScopeSeal.IsZero():
		return nil, fmt.Errorf("%w: the verification worker requires the pre-authorized scope seal", ErrOrderV2Qualification)
	case !verifySeals:
		var sealed evidence.OrderV2Scope
		if err := orderV2QualifOpenSeal(in.ScopeSeal, evidence.OrderKindScopeV2, nil, false, &sealed); err != nil {
			return nil, fmt.Errorf("%w: authorized scope seal does not open: %v", ErrOrderV2Qualification, err)
		}
		if !orderV2QualifSameJSON(scope, sealed) {
			return nil, fmt.Errorf("%w: supplied scope differs from its authorized seal", ErrOrderV2Qualification)
		}
		plan.scope, plan.scopeSeal = sealed, in.ScopeSeal
	case in.ScopeSeal.IsZero():
		seal, err := evidence.SealOrder(evidence.OrderKindScopeV2, scope, d.journal.key)
		if err != nil {
			return nil, fmt.Errorf("%w: cannot seal authorized scope: %v", ErrOrderV2Qualification, err)
		}
		plan.scope, plan.scopeSeal = scope, seal
	default:
		var sealed evidence.OrderV2Scope
		if err := orderV2QualifOpenSeal(in.ScopeSeal, evidence.OrderKindScopeV2, []ed25519.PublicKey{d.journal.pub}, true, &sealed); err != nil {
			return nil, fmt.Errorf("%w: authorized scope seal does not verify: %v", ErrOrderV2Qualification, err)
		}
		if !orderV2QualifSameJSON(scope, sealed) {
			return nil, fmt.Errorf("%w: supplied scope differs from its authorized seal", ErrOrderV2Qualification)
		}
		plan.scope, plan.scopeSeal = sealed, in.ScopeSeal
	}
	scope = plan.scope

	// Program pins must equal the authorized scope. A changed mandatory tool
	// invalidates the generation before any guest starts.
	wantPrograms := map[string]string{
		evidence.OrderV2PhaseBuilder:  scope.Programs.Builder,
		evidence.OrderV2PhaseTarget:   scope.Programs.Installer,
		evidence.OrderV2PhaseVerifier: scope.Programs.Verifier,
		evidence.OrderV2PhaseCapture:  scope.Programs.Observer,
	}
	plan.programs[evidence.OrderV2PhaseBuilder] = in.Pins.Builder
	plan.programs[evidence.OrderV2PhaseTarget] = in.Pins.Installer
	plan.programs[evidence.OrderV2PhaseVerifier] = in.Pins.Verifier
	if slices.Contains(scope.Phases, evidence.OrderV2PhaseCapture) {
		plan.programs[evidence.OrderV2PhaseCapture] = in.Pins.Observer
		if in.Pins.Sanitizer.Path == "" || in.Pins.Sanitizer.Digest != scope.Programs.Sanitizer {
			return nil, fmt.Errorf("%w: the sanitizer pin differs from the authorized scope", ErrOrderV2Qualification)
		}
	}
	for phase, program := range plan.programs {
		if program.Digest != wantPrograms[phase] {
			return nil, fmt.Errorf("%w: the %s program pin differs from the authorized scope", ErrOrderV2Qualification, phase)
		}
	}

	// Generation and return-chain continuity.
	plan.history = slices.Clone(in.History)
	var verifyKeys []ed25519.PublicKey
	if verifySeals {
		verifyKeys = []ed25519.PublicKey{d.journal.pub}
	}
	rows, err := orderV2QualifHistoryMode(scope, plan.history, verifyKeys, verifySeals)
	if err != nil {
		return nil, err
	}
	plan.generation = in.Generation
	if plan.generation == 0 {
		plan.generation = scope.Generation
	}
	if plan.generation < scope.Generation {
		return nil, fmt.Errorf("%w: candidate generation predates the authorized scope", ErrOrderV2Qualification)
	}
	if len(plan.history) == 0 {
		if in.PreviousReceipt != "" {
			return nil, fmt.Errorf("%w: a previous receipt needs a signed return history", ErrOrderV2Qualification)
		}
	} else {
		last := plan.history[len(plan.history)-1]
		if in.PreviousReceipt != last.Digest {
			return nil, fmt.Errorf("%w: previous receipt does not identify the last return", ErrOrderV2Qualification)
		}
		if rows[len(rows)-1].Generation >= plan.generation {
			return nil, fmt.Errorf("%w: replacement generation does not follow the return history", ErrOrderV2Qualification)
		}
	}
	plan.previous = in.PreviousReceipt

	// Retained corrections are carried into the replacement and re-observed.
	seenCorrections := map[string]bool{}
	for _, correction := range in.Corrections {
		obligation, ok := orderV2QualifObligation(scope, correction.Criterion)
		if !orderV2QualifName.MatchString(correction.ID) || seenCorrections[correction.ID] ||
			!orderV2QualifDigest(correction.Source) || !orderV2QualifDigest(correction.Digest) ||
			correction.SupersededBy != "" || !ok || correction.Check != obligation.Check {
			return nil, fmt.Errorf("%w: invalid retained correction %q", ErrOrderV2Qualification, correction.ID)
		}
		seenCorrections[correction.ID] = true
		plan.corrections = append(plan.corrections, correction)
	}

	// Attempts: one final captured change per authorized task, within the task
	// write grant and equal to the paths its own patch captures.
	tasks := map[string]evidence.OrderV2Task{}
	for _, task := range scope.Tasks {
		tasks[task.ID] = task
	}
	changed := map[string]bool{}
	for _, capture := range in.Attempts {
		attempt := capture.Attempt
		task, ok := tasks[attempt.Task]
		if !ok || attempt.ID != attempt.Task {
			return nil, fmt.Errorf("%w: attempt does not name an authorized task", ErrOrderV2Qualification)
		}
		if plan.attempts[attempt.Task].ID != "" {
			return nil, fmt.Errorf("%w: repeated attempt for task %q", ErrOrderV2Qualification, attempt.Task)
		}
		if !orderV2QualifCommit.MatchString(attempt.InputTree) || !orderV2QualifCommit.MatchString(attempt.OutputTree) ||
			attempt.InputTree == attempt.OutputTree || !orderV2QualifDigest(attempt.PatchDigest) {
			return nil, fmt.Errorf("%w: attempt %q is not a bounded captured change", ErrOrderV2Qualification, attempt.ID)
		}
		if len(capture.Patch) == 0 || !bytes.HasPrefix(capture.Patch, []byte("diff --git ")) ||
			digestOfBytes(capture.Patch) != attempt.PatchDigest {
			return nil, fmt.Errorf("%w: attempt %q patch is missing, unbound or substituted", ErrOrderV2Qualification, attempt.ID)
		}
		changes, err := orderV2QualifPatchChanges(capture.Patch)
		if err != nil {
			return nil, err
		}
		paths := map[string]bool{}
		for _, change := range changes {
			for _, changedPath := range []string{change.Before, change.After} {
				if changedPath == "" {
					continue
				}
				if err := orderV2QualifPath("attempt path", changedPath); err != nil {
					return nil, err
				}
				if !orderV2QualifWithin(task.WritePaths, changedPath) {
					return nil, fmt.Errorf("%w: attempt %q changed a path outside its write grant", ErrOrderV2Qualification, attempt.ID)
				}
				paths[changedPath] = true
				if !changed[changedPath] {
					changed[changedPath] = true
					plan.changedPaths = append(plan.changedPaths, changedPath)
				}
			}
		}
		recorded := map[string]bool{}
		for _, changedPath := range attempt.Paths {
			if orderV2QualifPath("attempt path", changedPath) != nil || recorded[changedPath] || !paths[changedPath] {
				return nil, fmt.Errorf("%w: attempt %q recorded paths differ from its captured patch", ErrOrderV2Qualification, attempt.ID)
			}
			recorded[changedPath] = true
		}
		if len(recorded) != len(paths) {
			return nil, fmt.Errorf("%w: attempt %q recorded paths differ from its captured patch", ErrOrderV2Qualification, attempt.ID)
		}
		plan.attempts[attempt.Task] = attempt
		plan.attemptPatches[attempt.Task] = capture.Patch
		plan.attemptChanges[attempt.Task] = changes
	}
	if len(plan.attempts) != len(scope.Tasks) {
		return nil, fmt.Errorf("%w: the qualification omits an authorized task capture", ErrOrderV2Qualification)
	}
	slices.Sort(plan.changedPaths)

	// Reuse links bind an already confirmed attempt to this generation.
	historyCandidates := map[string]bool{}
	for _, row := range rows {
		historyCandidates[row.CandidateDigest] = true
	}
	reused := map[string]bool{}
	for _, reuse := range in.Reuse {
		attempt, ok := plan.attempts[reuse.Task]
		if !ok || reuse.Attempt != reuse.Task || reused[reuse.Task] ||
			!orderV2QualifDigest(reuse.SourceCandidate) || !orderV2QualifName.MatchString(reuse.SourceAttempt) ||
			reuse.SourceAttempt != reuse.Task || !historyCandidates[reuse.SourceCandidate] {
			return nil, fmt.Errorf("%w: reuse link does not name a confirmed attempt", ErrOrderV2Qualification)
		}
		if reuse.SourceTree != attempt.InputTree || reuse.TargetTree != attempt.OutputTree ||
			reuse.SourcePatchDigest != attempt.PatchDigest || reuse.TargetPatchDigest != attempt.PatchDigest {
			return nil, fmt.Errorf("%w: reuse link differs from the copied attempt", ErrOrderV2Qualification)
		}
		reused[reuse.Task] = true
		plan.reuse = append(plan.reuse, reuse)
	}
	for task, attempt := range plan.attempts {
		if attempt.Reused != reused[task] {
			return nil, fmt.Errorf("%w: attempt %q reuse flag differs from its reuse link", ErrOrderV2Qualification, attempt.ID)
		}
	}
	if len(plan.reuse) > 0 && plan.previous == "" {
		return nil, fmt.Errorf("%w: reuse requires a replacement generation", ErrOrderV2Qualification)
	}

	// Repositories: the approved base, the combined tree, the combined patch
	// and exactly the materialized projection the builder may receive.
	if len(in.Repositories) != len(scope.Repositories) {
		return nil, fmt.Errorf("%w: the qualification omits or adds a repository", ErrOrderV2Qualification)
	}
	for repository, approved := range scope.Repositories {
		assembled, ok := in.Repositories[repository]
		if !ok || assembled.Base != approved.Base || !orderV2QualifCommit.MatchString(assembled.Tree) ||
			assembled.Tree == assembled.Base {
			return nil, fmt.Errorf("%w: repository %q has no bound assembled tree", ErrOrderV2Qualification, repository)
		}
		if len(assembled.Patch) == 0 || !bytes.HasPrefix(assembled.Patch, []byte("diff --git ")) {
			return nil, fmt.Errorf("%w: repository %q combined change is not a patch", ErrOrderV2Qualification, repository)
		}
		combinedChanges, err := orderV2QualifPatchChanges(assembled.Patch)
		if err != nil {
			return nil, err
		}
		want := map[string]bool{}
		for _, task := range scope.Tasks {
			if task.Repository != repository {
				continue
			}
			for _, change := range plan.attemptChanges[task.ID] {
				if change.Before != "" {
					want[change.Before] = true
				}
				if change.After != "" {
					want[change.After] = true
				}
			}
		}
		got := map[string]bool{}
		for _, change := range combinedChanges {
			if change.Before != "" {
				got[change.Before] = true
			}
			if change.After != "" {
				got[change.After] = true
			}
		}
		if !orderV2QualifSameSet(want, got) {
			return nil, fmt.Errorf("%w: repository %q assembly differs from its captured changes", ErrOrderV2Qualification, repository)
		}

		if len(assembled.Files) == 0 || len(assembled.Files) > orderV2QualifMaxProjectionFiles {
			return nil, fmt.Errorf("%w: repository %q projection is empty or oversized", ErrOrderV2Qualification, repository)
		}
		present := map[string]bool{}
		var total int64
		files := make([]OrderV2ProjectedFile, 0, len(assembled.Files))
		for _, file := range assembled.Files {
			if orderV2QualifProjectionPath(file.Path) != nil || present[file.Path] || !orderV2QualifDigest(file.Digest) ||
				digestOfBytes(file.Data) != file.Digest {
				return nil, fmt.Errorf("%w: repository %q projection entry is unsafe or substituted", ErrOrderV2Qualification, repository)
			}
			total += int64(len(file.Data))
			if total > orderV2QualifMaxProjectionBytes {
				return nil, fmt.Errorf("%w: repository %q projection exceeds its bound", ErrOrderV2Qualification, repository)
			}
			present[file.Path] = true
			files = append(files, file)
		}
		for _, task := range scope.Tasks {
			if task.Repository != repository {
				continue
			}
			for _, change := range plan.attemptChanges[task.ID] {
				if change.After != "" && !present[change.After] {
					return nil, fmt.Errorf("%w: repository %q projection omits the captured %q", ErrOrderV2Qualification, repository, change.After)
				}
				if change.Before != "" && change.Before != change.After && present[change.Before] {
					return nil, fmt.Errorf("%w: repository %q projection retains the removed %q", ErrOrderV2Qualification, repository, change.Before)
				}
			}
		}
		slices.SortFunc(files, func(a, b OrderV2ProjectedFile) int { return strings.Compare(a.Path, b.Path) })
		plan.repositories[repository] = evidence.OrderV2CombinedTree{
			Base: assembled.Base, Tree: assembled.Tree, PatchDigest: digestOfBytes(assembled.Patch),
		}
		plan.repoPatches[repository] = assembled.Patch
		plan.projections[repository] = files
	}

	// Required files: the operator's exact exported set, the package and the
	// trial instructions, and the fixed builder documents.
	required := map[string]bool{}
	for _, name := range scope.Files {
		if orderV2QualifPath("required file", name) != nil || required[name] || !orderV2QualifFileName(name) {
			return nil, fmt.Errorf("%w: invalid or repeated required file %q", ErrOrderV2Qualification, name)
		}
		required[name] = true
	}
	for _, name := range append([]string{"package.bin", evidence.OrderV2TrialInstructionsFile}, orderV2QualifBuilderDocuments...) {
		if !required[name] {
			return nil, fmt.Errorf("%w: the authorized scope does not require %s", ErrOrderV2Qualification, name)
		}
	}
	if len(in.TrialInstructions) == 0 || int64(len(in.TrialInstructions)) > evidence.MaxAttachmentBytes ||
		len(bytes.TrimSpace(in.TrialInstructions)) == 0 {
		return nil, fmt.Errorf("%w: missing or oversized trial instructions", ErrOrderV2Qualification)
	}
	plan.trialDocument = in.TrialInstructions
	if len(in.Documents) > orderV2QualifMaxDocuments {
		return nil, fmt.Errorf("%w: too many supplied documents", ErrOrderV2Qualification)
	}
	for name, data := range in.Documents {
		if !required[name] || name == "package.bin" || name == evidence.OrderV2TrialInstructionsFile ||
			slices.Contains(orderV2QualifBuilderDocuments, name) {
			return nil, fmt.Errorf("%w: supplied document %q is not an authorized supporting file", ErrOrderV2Qualification, name)
		}
		if len(data) == 0 || int64(len(data)) > evidence.MaxAttachmentBytes {
			return nil, fmt.Errorf("%w: supplied document %q is empty or oversized", ErrOrderV2Qualification, name)
		}
		plan.documents[name] = data
	}

	plan.verifierChecks, plan.captureChecks = orderV2QualifProbes(scope)
	for _, probe := range plan.captureChecks {
		if !orderV2QualifName.MatchString("media-" + probe.ID) {
			return nil, fmt.Errorf("%w: visible criterion %q is too long for a media binding", ErrOrderV2Qualification, probe.ID)
		}
	}
	for _, name := range scope.Files {
		if name != evidence.OrderV2TrialInstructionsFile {
			plan.verifierFiles = append(plan.verifierFiles, name)
		}
	}
	for repository := range plan.repoPatches {
		plan.verifierFiles = append(plan.verifierFiles, evidence.OrderV2SourcePatchName(repository))
	}
	for _, task := range scope.Tasks {
		plan.verifierFiles = append(plan.verifierFiles, evidence.OrderV2AttemptPatchName(task.ID))
	}
	slices.Sort(plan.verifierFiles)
	return plan, nil
}

// orderV2QualifScopeShape mirrors the contract's structural scope checks so an
// unusable scope is refused before any program runs. The sealed candidate is
// still re-verified by evidence.VerifyOrderV2 afterwards.
func orderV2QualifScopeShape(scope evidence.OrderV2Scope) error {
	bad := func(format string, args ...any) error {
		return fmt.Errorf("%w: "+format, append([]any{ErrOrderV2Qualification}, args...)...)
	}
	if !orderV2QualifToken.MatchString(scope.OrderID) || scope.Revision == 0 || scope.Generation == 0 {
		return bad("incomplete scope identity")
	}
	if !orderV2QualifDigest(scope.PolicyDigest) || !orderV2QualifDigest(scope.ContextDigest) {
		return bad("scope policy or context digest is invalid")
	}
	if len(scope.Repositories) == 0 || len(scope.Tasks) == 0 || len(scope.Checks) == 0 || len(scope.Obligations) == 0 {
		return bad("scope is missing repositories, tasks, checks or obligations")
	}
	repositories := map[string]bool{}
	for id, repository := range scope.Repositories {
		if !orderV2QualifName.MatchString(id) || !orderV2QualifCommit.MatchString(repository.Base) {
			return bad("invalid approved repository %q", id)
		}
		repositories[id] = true
	}
	tasks := map[string]evidence.OrderV2Task{}
	for _, task := range scope.Tasks {
		if !orderV2QualifName.MatchString(task.ID) || tasks[task.ID].ID != "" || !repositories[task.Repository] {
			return bad("invalid or repeated task %q", task.ID)
		}
		if !orderV2QualifToken.MatchString(task.Owner) || len(task.WritePaths) == 0 {
			return bad("task %q has no owner or write grant", task.ID)
		}
		for _, root := range append(slices.Clone(task.ReadPaths), task.WritePaths...) {
			if orderV2QualifPath("task path", root) != nil {
				return bad("task %q has an invalid path grant", task.ID)
			}
		}
		for name, version := range task.Interfaces {
			if !orderV2QualifName.MatchString(name) || !orderV2QualifToken.MatchString(version) {
				return bad("task %q has an invalid interface version", task.ID)
			}
		}
		tasks[task.ID] = task
	}
	for _, task := range scope.Tasks {
		for _, dependency := range task.DependsOn {
			if dependency == task.ID || tasks[dependency].ID == "" {
				return bad("task %q has an unknown dependency", task.ID)
			}
		}
	}
	visible, mandatoryAutomation := false, false
	usedChecks := map[string]bool{}
	for name, check := range scope.Checks {
		if !orderV2QualifName.MatchString(name) || strings.TrimSpace(check.Expected) == "" || strings.TrimSpace(check.Unit) == "" {
			return bad("check %q has no bounded identity, expected value or unit", name)
		}
		switch check.Family {
		case evidence.OrderV2FamilyManual:
			if check.ManualRole == "" || !orderV2QualifToken.MatchString(check.ManualRole) ||
				strings.TrimSpace(check.Rubric) == "" || check.FixtureDigest != "" || check.ToolDigest != "" {
				return bad("manual check %q is not a bounded reviewer rubric", name)
			}
		case evidence.OrderV2FamilyProgrammatic, evidence.OrderV2FamilyVisible:
			if check.ManualRole != "" || !orderV2QualifDigest(check.FixtureDigest) || !orderV2QualifDigest(check.ToolDigest) {
				return bad("machine check %q is missing its approved fixture or tool", name)
			}
			if check.Family == evidence.OrderV2FamilyVisible {
				visible = true
			}
		default:
			return bad("check %q has an unknown family", name)
		}
		if check.Mandatory && check.Family != evidence.OrderV2FamilyManual {
			mandatoryAutomation = true
		}
	}
	if !mandatoryAutomation {
		return bad("scope has no mandatory automated check")
	}
	if len(scope.Obligations) > orderV2QualifMaxObligations {
		return bad("scope declares too many criteria")
	}
	obligations := map[string]evidence.OrderV2Obligation{}
	for _, obligation := range scope.Obligations {
		check, ok := scope.Checks[obligation.Check]
		if !orderV2QualifName.MatchString(obligation.ID) || obligations[obligation.ID].ID != "" || !ok ||
			tasks[obligation.Task].ID == "" || obligation.Manual != (check.Family == evidence.OrderV2FamilyManual) {
			return bad("invalid or repeated obligation %q", obligation.ID)
		}
		obligations[obligation.ID] = obligation
		usedChecks[obligation.Check] = true
	}
	for name, check := range scope.Checks {
		if check.Mandatory && !usedChecks[name] {
			return bad("mandatory check %q is not bound to any criterion", name)
		}
	}
	if !orderV2QualifDigest(scope.Programs.Builder) || !orderV2QualifDigest(scope.Programs.Installer) ||
		!orderV2QualifDigest(scope.Programs.Verifier) {
		return bad("scope is missing a pinned builder, installer or verifier")
	}
	if visible {
		if !orderV2QualifDigest(scope.Programs.Observer) || !orderV2QualifDigest(scope.Programs.Sanitizer) {
			return bad("visible checks require pinned observer and sanitizer programs")
		}
	}
	if scope.Limits.AttachmentBytes <= 0 || scope.Limits.AttachmentFiles <= 0 || scope.Limits.SpendMicros <= 0 ||
		scope.Limits.RepairAttempts < 0 || scope.Limits.TrialMinutes < 0 {
		return bad("scope limits are not bounded")
	}
	seenPhases := map[string]bool{}
	previousPhase := -1
	for _, phase := range scope.Phases {
		index, ok := orderV2QualifPhaseOrder[phase]
		if !ok || seenPhases[phase] || index <= previousPhase {
			return bad("invalid or out-of-order phase %q", phase)
		}
		seenPhases[phase] = true
		previousPhase = index
	}
	for _, requiredPhase := range []string{evidence.OrderV2PhaseBuilder, evidence.OrderV2PhaseTarget, evidence.OrderV2PhaseVerifier} {
		if !seenPhases[requiredPhase] {
			return bad("scope does not require the %s phase", requiredPhase)
		}
	}
	if visible != seenPhases[evidence.OrderV2PhaseCapture] {
		return bad("capture phase must be required exactly when a visible check exists")
	}
	requiredFiles := map[string]bool{}
	for _, name := range scope.Files {
		if orderV2QualifPath("required file", name) != nil || requiredFiles[name] || !orderV2QualifFileName(name) {
			return bad("invalid or repeated required file %q", name)
		}
		requiredFiles[name] = true
	}
	for _, name := range []string{"package.bin", evidence.OrderV2TrialInstructionsFile} {
		if !requiredFiles[name] {
			return bad("scope does not require %s", name)
		}
	}
	assignments := map[string]bool{}
	for _, assignment := range scope.Trials {
		if !orderV2QualifName.MatchString(assignment.ID) || assignments[assignment.ID] ||
			!orderV2QualifToken.MatchString(assignment.Reviewer) || !orderV2QualifToken.MatchString(assignment.Role) {
			return bad("invalid or repeated trial assignment %q", assignment.ID)
		}
		assignments[assignment.ID] = true
	}
	if len(scope.Trials) == 0 {
		return bad("scope assigns no trial reviewer")
	}
	for _, supersession := range scope.Supersessions {
		if !orderV2QualifName.MatchString(supersession.ID) || strings.TrimSpace(supersession.Authority) == "" ||
			strings.TrimSpace(supersession.Reason) == "" {
			return bad("invalid scope supersession")
		}
	}
	return nil
}

func orderV2QualifProbes(scope evidence.OrderV2Scope) (verifier, capture []orderV2QualifProbe) {
	for _, obligation := range scope.Obligations {
		check := scope.Checks[obligation.Check]
		if obligation.Manual || check.Family == evidence.OrderV2FamilyManual {
			continue
		}
		probe := orderV2QualifProbe{ID: obligation.ID, Check: obligation.Check, FixtureDigest: check.FixtureDigest}
		if check.Family == evidence.OrderV2FamilyVisible {
			capture = append(capture, probe)
		} else {
			verifier = append(verifier, probe)
		}
	}
	return verifier, capture
}

func orderV2QualifHistory(scope evidence.OrderV2Scope, seals []evidence.OrderSeal, keys []ed25519.PublicKey) ([]evidence.OrderV2Disposition, error) {
	return orderV2QualifHistoryMode(scope, seals, keys, true)
}

func orderV2QualifHistoryMode(scope evidence.OrderV2Scope, seals []evidence.OrderSeal, keys []ed25519.PublicKey, verify bool) ([]evidence.OrderV2Disposition, error) {
	rows := make([]evidence.OrderV2Disposition, len(seals))
	previous := ""
	var lastGeneration, lastRevision uint64
	for index := range seals {
		if err := orderV2QualifOpenSeal(seals[index], evidence.OrderKindDispositionV2, keys, verify, &rows[index]); err != nil {
			return nil, fmt.Errorf("%w: return history does not verify: %v", ErrOrderV2Qualification, err)
		}
		row := rows[index]
		if row.OrderID != scope.OrderID || row.Revision == 0 || row.Revision < lastRevision || row.Revision > scope.Revision ||
			row.Generation <= lastGeneration || !orderV2QualifDigest(row.CandidateDigest) ||
			row.Outcome != evidence.OrderV2OutcomeReturned || row.PreviousReceipt != previous {
			return nil, fmt.Errorf("%w: invalid V2 return history", ErrOrderV2Qualification)
		}
		previous = seals[index].Digest
		lastGeneration, lastRevision = row.Generation, row.Revision
	}
	return rows, nil
}

func (p *orderV2QualifPlan) attemptList() []evidence.OrderV2Attempt {
	out := make([]evidence.OrderV2Attempt, 0, len(p.scope.Tasks))
	for _, task := range p.scope.Tasks {
		out = append(out, p.attempts[task.ID])
	}
	return out
}

func (p *orderV2QualifPlan) correctionIDs() []string {
	ids := make([]string, 0, len(p.corrections))
	for _, correction := range p.corrections {
		ids = append(ids, correction.ID)
	}
	return ids
}

// v2QualifBackend splits the qualification phase boundary: the coordinator
// desk reserves phases and books only the observer's signed final measurement;
// the journal-free verification worker claims first-use rights through the
// admission socket, meters with its own observer peer and returns signed usage
// for the coordinator to settle after verifying the candidate evidence.
type v2QualifBackend interface {
	ReservePhase(ctx context.Context, plan *orderV2QualifPlan, phase string, funding v2QualifPhaseFunding) error
	CreateGuest(ctx context.Context, provider sandbox.Provider, guard *V2CreateGuard, plan *orderV2QualifPlan, phase string, funding v2QualifPhaseFunding, spec sandbox.Spec) (sandbox.Sandbox, error)
	MeterPhase(ctx context.Context, plan *orderV2QualifPlan, phase string, funding v2QualifPhaseFunding, sb sandbox.Sandbox, run func(context.Context) error) (OrderUsage, error)
	SettlePhase(ctx context.Context, plan *orderV2QualifPlan, phase string, funding v2QualifPhaseFunding, cubeID string, usage OrderUsage) error
	Now() time.Time
}

type v2DeskQualifBackend struct{ desk *V2Desk }

func (b v2DeskQualifBackend) Now() time.Time { return b.desk.Now() }

func (b v2DeskQualifBackend) ReservePhase(_ context.Context, plan *orderV2QualifPlan, phase string, funding v2QualifPhaseFunding) error {
	if _, err := b.desk.Reserve(V2ReserveRequest{
		Order: plan.orderID, EffectID: funding.EffectID, Phase: V2PhaseVerification, Lease: funding.Lease,
		Account: plan.policy.Account, Principal: "coordinator", Micros: funding.Micros, At: b.desk.Now(),
	}); err != nil {
		return fmt.Errorf("%w: cannot reserve the %s guest: %v", ErrOrderV2Qualification, phase, err)
	}
	return nil
}

func (b v2DeskQualifBackend) CreateGuest(ctx context.Context, provider sandbox.Provider, guard *V2CreateGuard, plan *orderV2QualifPlan, _ string, funding v2QualifPhaseFunding, spec sandbox.Spec) (sandbox.Sandbox, error) {
	request := V2FirstUseRequest{
		EffectID: funding.EffectID, Kind: V2ClaimCreation, Phase: V2PhaseVerification,
		Lease: funding.Lease, Account: plan.policy.Account, At: b.desk.Now(),
	}
	claim, err := b.desk.ClaimFirstUse(plan.orderID, request)
	if err != nil {
		return nil, err
	}
	if claim.Status != V2FirstUseClaimed {
		return nil, fmt.Errorf("qualification creation claim is %s; reconcile instead of creating a second guest", claim.Status)
	}
	adapter := V2CreationAdapter{Provider: provider, Authority: b.desk, Guard: guard, Account: plan.policy.Account, Now: b.desk.Now}
	return adapter.Create(ctx, plan.orderID, funding.EffectID, V2PhaseVerification, funding.Lease, spec)
}

func (b v2DeskQualifBackend) MeterPhase(ctx context.Context, plan *orderV2QualifPlan, phase string, funding v2QualifPhaseFunding, sb sandbox.Sandbox, run func(context.Context) error) (OrderUsage, error) {
	var usage OrderUsage
	rt := b.desk.policy.Runtime
	request := V2FirstUseRequest{
		EffectID: funding.EffectID, Kind: V2ClaimMetering, Phase: V2PhaseVerification, Lease: funding.Lease,
		CubeID: sb.ID(), Account: plan.policy.Account, At: b.desk.Now(),
	}
	claim, err := b.desk.ClaimFirstUse(plan.orderID, request)
	if err != nil {
		return usage, fmt.Errorf("%w: %s phase could not claim metering: %v", ErrOrderV2Qualification, phase, err)
	}
	if claim.Status != V2FirstUseClaimed {
		return usage, fmt.Errorf("%w: %s phase metering claim is %s; reconcile instead of metering twice", ErrOrderV2Qualification, phase, claim.Status)
	}
	if _, err = b.desk.BeginFirstUse(plan.orderID, request); err != nil {
		return usage, fmt.Errorf("%w: %s phase could not begin metering: %v", ErrOrderV2Qualification, phase, err)
	}
	usage, err = rt.Meter(ctx, sb.ID(), funding.Lease, rt.Model, funding.Micros, run)
	if err != nil {
		return usage, fmt.Errorf("%w: %s phase meter: %v", ErrOrderV2Qualification, phase, err)
	}
	if len(usage.Reservation.Signature) == 0 || len(usage.Completion.Signature) == 0 {
		return usage, fmt.Errorf("%w: %s phase meter returned no signed final measurement", ErrOrderV2Qualification, phase)
	}
	if err = rt.VerifyUsage(usage, sb.ID(), funding.Lease, rt.Model, funding.Micros); err != nil {
		return usage, fmt.Errorf("%w: %s phase signed usage does not verify: %v", ErrOrderV2Qualification, phase, err)
	}
	return usage, nil
}

func (b v2DeskQualifBackend) SettlePhase(_ context.Context, plan *orderV2QualifPlan, phase string, funding v2QualifPhaseFunding, _ string, usage OrderUsage) error {
	if len(usage.Completion.Signature) == 0 || len(usage.Reservation.Signature) == 0 {
		return fmt.Errorf("%w: %s phase has no signed final measurement to settle", ErrOrderV2Qualification, phase)
	}
	result, err := b.desk.Settle(V2Settlement{
		Order: plan.orderID, EffectID: funding.EffectID, Final: true,
		Usage: &usage, LeaseToken: funding.Lease, Model: b.desk.policy.Runtime.Model,
	})
	if err != nil {
		return fmt.Errorf("%w: cannot settle %s phase usage: %v", ErrOrderV2Qualification, phase, err)
	}
	if result.Status != V2SettlementSettled {
		return fmt.Errorf("%w: %s phase usage was not settled (%s)", ErrOrderV2Qualification, phase, result.Status)
	}
	return nil
}

func (p *orderV2QualifPlan) phaseFundingFor(phase string) v2QualifPhaseFunding {
	if p.funding != nil {
		if funding, ok := p.funding[phase]; ok && funding.EffectID != "" && funding.Lease != "" && funding.Micros > 0 {
			return funding
		}
	}
	return v2QualifPhaseFunding{
		EffectID: p.phaseEffect(phase), Lease: p.phaseLease(phase), Micros: p.reserveMicros,
	}
}

func orderV2QualifGuestSpec(plan *orderV2QualifPlan, phase string, funding v2QualifPhaseFunding) sandbox.Spec {
	internet := false
	allowOut := plan.pins.AllowOut
	if (phase == evidence.OrderV2PhaseBuilder || phase == evidence.OrderV2PhaseTarget) && len(plan.pins.BaseAllowOut) > 0 {
		allowOut = plan.pins.BaseAllowOut
	}
	return sandbox.Spec{
		Template:    plan.pins.Template,
		IdleTimeout: time.Duration(plan.pins.TimeoutSeconds) * time.Second,
		Metadata: map[string]string{
			v2MetadataOrigin:  v2OriginV2,
			v2MetadataOrder:   plan.orderID,
			v2MetadataEffect:  funding.EffectID,
			v2MetadataPurpose: "qualification-" + phase,
		},
		Network: sandbox.Network{AllowInternet: &internet, AllowOut: slices.Clone(allowOut)},
	}
}

// orderV2QualifCreateGuest creates one guarded guest and verifies its template
// contract before any program runs. A wrong template is destroyed before the
// error returns; an unconfirmed teardown is joined to the refusal.
func orderV2QualifCreateGuest(ctx context.Context, provider sandbox.Provider, plan *orderV2QualifPlan, backend v2QualifBackend, phase string, funding v2QualifPhaseFunding, _ time.Time) (sandbox.Sandbox, error) {
	sb, err := backend.CreateGuest(ctx, provider, plan.guard, plan, phase, funding, orderV2QualifGuestSpec(plan, phase, funding))
	if err != nil {
		return nil, fmt.Errorf("%w: cannot create the %s guest: %v", ErrOrderV2Qualification, phase, err)
	}
	if sb.Template() != plan.pins.Template {
		templateErr := fmt.Errorf("%w: %s guest came from the wrong template", ErrOrderV2Qualification, phase)
		if _, closeErr := orderV2QualifCloseGuest(ctx, provider, sb); closeErr != nil {
			return nil, errors.Join(templateErr, closeErr)
		}
		return nil, templateErr
	}
	return sb, nil
}

// orderV2QualifCloseGuest destroys one guest and confirms it is gone. Cleanup
// confirmation alone never settles spend: a missing signed final measurement
// leaves the reservation and its claims held for reconciliation.
func orderV2QualifCloseGuest(ctx context.Context, provider sandbox.Provider, sb sandbox.Sandbox) (time.Time, error) {
	if sb == nil {
		return time.Time{}, fmt.Errorf("%w: missing qualification guest", ErrOrderV2Qualification)
	}
	id := sb.ID()
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
	defer cancel()
	if err := provider.Destroy(cleanup, id); err != nil {
		return time.Time{}, fmt.Errorf("%w: cannot destroy qualification guest %s: %v", ErrOrderV2Qualification, id, err)
	}
	live, err := provider.List(cleanup)
	if err != nil {
		return time.Time{}, fmt.Errorf("%w: cannot confirm qualification cleanup: %v", ErrOrderV2Qualification, err)
	}
	for _, info := range live {
		if info.ID == id {
			return time.Time{}, fmt.Errorf("%w: qualification guest %s cleanup is unconfirmed", ErrOrderV2Qualification, id)
		}
	}
	return time.Now().UTC(), nil
}

// orderV2QualifRunPhaseCore creates one disposable guest, runs the workload
// inside the admitted meter window, confirms teardown and only then settles the
// signed final measurement.
func orderV2QualifRunPhaseCore(ctx context.Context, provider sandbox.Provider, plan *orderV2QualifPlan, backend v2QualifBackend, phase string, run func(context.Context, sandbox.Sandbox) error) (orderV2QualifPhaseRun, OrderUsage, error) {
	var result orderV2QualifPhaseRun
	var usage OrderUsage
	funding := plan.phaseFundingFor(phase)
	if err := backend.ReservePhase(ctx, plan, phase, funding); err != nil {
		return result, usage, err
	}
	phaseCtx, cancel := context.WithTimeout(ctx, time.Duration(plan.pins.TimeoutSeconds)*time.Second)
	defer cancel()
	started := time.Now().UTC()
	sb, err := orderV2QualifCreateGuest(phaseCtx, provider, plan, backend, phase, funding, started)
	if err != nil {
		return result, usage, err
	}
	usage, runErr := backend.MeterPhase(phaseCtx, plan, phase, funding, sb, func(runCtx context.Context) error {
		return run(runCtx, sb)
	})
	if runErr != nil {
		phaseErr := fmt.Errorf("%w: %s phase failed: %v", ErrOrderV2Qualification, phase, runErr)
		if _, closeErr := orderV2QualifCloseGuest(phaseCtx, provider, sb); closeErr != nil {
			return result, usage, errors.Join(phaseErr, closeErr)
		}
		return result, usage, phaseErr
	}
	ended, err := orderV2QualifCloseGuest(phaseCtx, provider, sb)
	if err != nil {
		return result, usage, err
	}
	if err = backend.SettlePhase(ctx, plan, phase, funding, sb.ID(), usage); err != nil {
		return result, usage, err
	}
	return orderV2QualifPhaseRun{CubeID: sb.ID(), Started: started, Ended: ended}, usage, nil
}

// orderV2QualifExecution is the journal-free phase result shared by the
// library QualifyOrderV2 path and the production verification worker activity.
type orderV2QualifExecution struct {
	Built      orderV2QualifBuilt
	Observed   map[string]orderV2QualifSeen
	Runs       map[string]orderV2QualifPhaseRun
	Usages     map[string]OrderUsage
	TargetCube string
	Challenge  string
	Assembled  orderV2QualifAssembled
	Phases     map[string]evidence.OrderV2PhaseReceipt
}

// orderV2QualifExecute runs the shared builder, installer, verifier and capture
// phases. Guests are disposable; every phase requires its own signed final
// measurement and confirmed cleanup. The target remains live until the verifier
// and capture phases finish, then its teardown and signed usage settle.
func orderV2QualifExecute(ctx context.Context, provider sandbox.Provider, plan *orderV2QualifPlan, backend v2QualifBackend, challenge string) (exec orderV2QualifExecution, err error) {
	exec = orderV2QualifExecution{Runs: map[string]orderV2QualifPhaseRun{}, Usages: map[string]OrderUsage{}, Challenge: challenge}
	plan.challenge = challenge

	builderRun, builderUsage, err := orderV2QualifRunPhaseCore(ctx, provider, plan, backend, evidence.OrderV2PhaseBuilder, func(phaseCtx context.Context, sb sandbox.Sandbox) error {
		got, buildErr := orderV2QualifBuild(phaseCtx, sb, plan)
		if buildErr != nil {
			return buildErr
		}
		exec.Built = got
		return nil
	})
	if err != nil {
		return exec, err
	}
	exec.Runs[evidence.OrderV2PhaseBuilder] = builderRun
	exec.Usages[evidence.OrderV2PhaseBuilder] = builderUsage

	targetFunding := plan.phaseFundingFor(evidence.OrderV2PhaseTarget)
	if err = backend.ReservePhase(ctx, plan, evidence.OrderV2PhaseTarget, targetFunding); err != nil {
		return exec, err
	}
	targetCtx, targetCancel := context.WithTimeout(ctx, time.Duration(plan.pins.TimeoutSeconds)*time.Second)
	targetStarted := time.Now().UTC()
	target, err := orderV2QualifCreateGuest(targetCtx, provider, plan, backend, evidence.OrderV2PhaseTarget, targetFunding, targetStarted)
	if err != nil {
		targetCancel()
		return exec, err
	}
	exec.TargetCube = target.ID()
	targetEnded := targetStarted
	targetUsage, installErr := backend.MeterPhase(targetCtx, plan, evidence.OrderV2PhaseTarget, targetFunding, target, func(runCtx context.Context) error {
		if err := orderV2QualifTransferEnvironment(runCtx, target, plan); err != nil {
			return err
		}
		if err := orderV2QualifWrite(runCtx, target, "/workspace/package.bin", exec.Built.Package, exec.Built.PackageDigest); err != nil {
			return err
		}
		if _, err := plan.programs[evidence.OrderV2PhaseTarget].run(runCtx, target, orderPackage{exec.Built.PackageDigest}); err != nil {
			return fmt.Errorf("%w: installer failed: %v", ErrOrderV2Qualification, err)
		}
		targetEnded = time.Now().UTC()
		return nil
	})
	targetCancel()
	targetOpen := true
	closeTarget := func() error {
		if !targetOpen {
			return nil
		}
		targetOpen = false
		ended, closeErr := orderV2QualifCloseGuest(ctx, provider, target)
		if closeErr != nil {
			return closeErr
		}
		if installErr == nil && len(targetUsage.Reservation.Signature) != 0 && len(targetUsage.Completion.Signature) != 0 {
			if settleErr := backend.SettlePhase(ctx, plan, evidence.OrderV2PhaseTarget, targetFunding, target.ID(), targetUsage); settleErr != nil {
				return settleErr
			}
			exec.Usages[evidence.OrderV2PhaseTarget] = targetUsage
		}
		runEnded := targetEnded
		if !runEnded.After(targetStarted) {
			runEnded = ended
		}
		exec.Runs[evidence.OrderV2PhaseTarget] = orderV2QualifPhaseRun{CubeID: target.ID(), Started: targetStarted, Ended: runEnded}
		return nil
	}
	defer func() {
		if closeErr := closeTarget(); closeErr != nil {
			err = errors.Join(err, closeErr)
		}
	}()
	if installErr != nil {
		phaseErr := fmt.Errorf("%w: %s phase failed: %v", ErrOrderV2Qualification, evidence.OrderV2PhaseTarget, installErr)
		if closeErr := closeTarget(); closeErr != nil {
			return exec, errors.Join(phaseErr, closeErr)
		}
		return exec, phaseErr
	}

	var observed map[string]orderV2QualifSeen
	verifierRun, verifierUsage, err := orderV2QualifRunPhaseCore(ctx, provider, plan, backend, evidence.OrderV2PhaseVerifier, func(phaseCtx context.Context, sb sandbox.Sandbox) error {
		got, observeErr := orderV2QualifVerify(phaseCtx, sb, plan, target.ID(), challenge, exec.Built)
		if observeErr != nil {
			return observeErr
		}
		observed = got
		return nil
	})
	if err != nil {
		return exec, err
	}
	exec.Runs[evidence.OrderV2PhaseVerifier] = verifierRun
	exec.Usages[evidence.OrderV2PhaseVerifier] = verifierUsage

	if len(plan.captureChecks) > 0 {
		captureRun, captureUsage, captureErr := orderV2QualifRunPhaseCore(ctx, provider, plan, backend, evidence.OrderV2PhaseCapture, func(phaseCtx context.Context, sb sandbox.Sandbox) error {
			captured, observeErr := orderV2QualifObserveCapture(phaseCtx, sb, plan, target.ID(), challenge, exec.Built)
			if observeErr != nil {
				return observeErr
			}
			for id, row := range captured {
				if _, exists := observed[id]; exists {
					return fmt.Errorf("%w: duplicate captured criterion %q", ErrOrderV2Qualification, id)
				}
				observed[id] = row
			}
			return nil
		})
		if captureErr != nil {
			return exec, captureErr
		}
		exec.Runs[evidence.OrderV2PhaseCapture] = captureRun
		exec.Usages[evidence.OrderV2PhaseCapture] = captureUsage
	}

	if err = closeTarget(); err != nil {
		return exec, err
	}
	exec.Observed = observed
	exec.Phases, err = orderV2QualifPhases(plan, challenge, exec.Runs, exec.Built.PackageDigest, exec.Built.InputDigest)
	if err != nil {
		return exec, err
	}
	exec.Assembled, err = orderV2QualifAssemble(plan, exec.Built, challenge, target.ID(), observed)
	if err != nil {
		return exec, err
	}
	return exec, nil
}

func orderV2QualifWrite(ctx context.Context, sb sandbox.Sandbox, name string, data []byte, digest string) error {
	if !orderV2QualifDigest(digest) {
		return fmt.Errorf("%w: transfer %s has no approved digest", ErrOrderV2Qualification, name)
	}
	if err := sb.WriteFile(ctx, name, data); err != nil {
		return fmt.Errorf("%w: cannot transfer %s: %v", ErrOrderV2Qualification, name, err)
	}
	got, err := sb.ReadFile(ctx, name)
	if err != nil || digestOfBytes(got) != digest {
		return fmt.Errorf("%w: %s did not transfer intact", ErrOrderV2Qualification, name)
	}
	return nil
}

// orderV2QualifTransferEnvironment writes every digest-bound slice
// environment manifest into the qualification guest at its fixed path. Missing,
// tampered or oversized manifests fail closed before the guest program runs.
func orderV2QualifTransferEnvironment(ctx context.Context, sb sandbox.Sandbox, plan *orderV2QualifPlan) error {
	if plan == nil || len(plan.environment) == 0 {
		return nil
	}
	for _, file := range plan.environment {
		if !v2EnvironmentManifestValid(file) {
			return fmt.Errorf("%w: invalid or tampered environment manifest", ErrOrderV2Qualification)
		}
		if err := orderV2QualifWrite(ctx, sb, file.GuestPath, file.Data, file.Digest); err != nil {
			return err
		}
	}
	return nil
}

func orderV2QualifBuild(ctx context.Context, sb sandbox.Sandbox, plan *orderV2QualifPlan) (orderV2QualifBuilt, error) {
	var built orderV2QualifBuilt
	input := orderV2QualifBuildInput{Repositories: map[string]orderV2QualifBuildSource{}}
	for _, repository := range slices.Sorted(maps.Keys(plan.projections)) {
		dir := "/workspace/repo-" + repository
		for _, file := range plan.projections[repository] {
			if err := orderV2QualifWrite(ctx, sb, dir+"/"+file.Path, file.Data, file.Digest); err != nil {
				return built, err
			}
		}
		combined := plan.repositories[repository]
		input.Repositories[repository] = orderV2QualifBuildSource{Dir: dir, Base: combined.Base, Tree: combined.Tree}
	}
	raw, err := plan.programs[evidence.OrderV2PhaseBuilder].run(ctx, sb, input)
	if err != nil {
		return built, fmt.Errorf("%w: builder failed: %v", ErrOrderV2Qualification, err)
	}
	var pkg orderPackage
	if !orderProgramOutput(raw, &pkg) || !orderV2QualifDigest(pkg.PackageDigest) {
		return built, fmt.Errorf("%w: builder did not identify one package", ErrOrderV2Qualification)
	}
	built.PackageDigest = pkg.PackageDigest
	built.InputDigest = digestOfBytes(orderJSON(input))
	built.Documents = map[string][]byte{}
	for _, name := range append([]string{"package.bin"}, orderV2QualifBuilderDocuments...) {
		data, err := orderReadArtifact(ctx, sb, name)
		if err != nil {
			return built, fmt.Errorf("%w: builder artifact %s is missing: %v", ErrOrderV2Qualification, name, err)
		}
		if name == "package.bin" {
			if digestOfBytes(data) != pkg.PackageDigest {
				return built, fmt.Errorf("%w: package bytes differ from the builder digest", ErrOrderV2Qualification)
			}
			built.Package = data
			continue
		}
		if err := orderV2QualifDocument(name, data); err != nil {
			return built, err
		}
		built.Documents[name] = data
	}
	return built, nil
}

func orderV2QualifVerify(ctx context.Context, sb sandbox.Sandbox, plan *orderV2QualifPlan, targetCube, challenge string, built orderV2QualifBuilt) (map[string]orderV2QualifSeen, error) {
	if err := orderV2QualifTransferEnvironment(ctx, sb, plan); err != nil {
		return nil, err
	}
	manifest := map[string]string{}
	for _, name := range plan.verifierFiles {
		data, ok := orderV2QualifFileData(plan, built, name)
		if !ok {
			return nil, fmt.Errorf("%w: verifier transfer %s has no trusted source", ErrOrderV2Qualification, name)
		}
		digest := digestOfBytes(data)
		if err := orderV2QualifWrite(ctx, sb, "/workspace/"+name, data, digest); err != nil {
			return nil, err
		}
		manifest[name] = digest
	}
	input := orderV2QualifProbeInput{TargetCubeID: targetCube, Challenge: challenge, Manifest: manifest, Checks: plan.verifierChecks}
	raw, err := plan.programs[evidence.OrderV2PhaseVerifier].run(ctx, sb, input)
	if err != nil {
		return nil, fmt.Errorf("%w: verifier failed: %v", ErrOrderV2Qualification, err)
	}
	var report orderV2QualifProbeReport
	if !orderProgramOutput(raw, &report) || report.TargetCubeID != targetCube || report.Challenge != challenge {
		return nil, fmt.Errorf("%w: invalid, stale or unbound verifier observations", ErrOrderV2Qualification)
	}
	rows := map[string]orderV2QualifObservation{}
	for _, row := range report.Observations {
		if _, exists := rows[row.ID]; exists {
			return nil, fmt.Errorf("%w: repeated verifier observation", ErrOrderV2Qualification)
		}
		rows[row.ID] = row
	}
	expected := map[string]orderV2QualifProbe{}
	for _, probe := range plan.verifierChecks {
		expected[probe.ID] = probe
	}
	seen := map[string]orderV2QualifSeen{}
	for id, probe := range expected {
		row, ok := rows[id]
		if !ok {
			seen[id] = orderV2QualifSeen{ID: id, Check: probe.Check, Status: evidence.OrderV2StatusMissing}
			continue
		}
		if row.Check != probe.Check {
			return nil, fmt.Errorf("%w: verifier observation %q differs from its approved check", ErrOrderV2Qualification, id)
		}
		if row.Status != "" && row.Status != evidence.OrderV2StatusInconclusive {
			return nil, fmt.Errorf("%w: verifier observation %q is a verdict, not a measurement", ErrOrderV2Qualification, id)
		}
		if row.Status == evidence.OrderV2StatusInconclusive && row.Actual == "" && row.Unit == "" && row.ProofDigest == "" {
			seen[id] = orderV2QualifSeen{ID: id, Check: probe.Check, Status: evidence.OrderV2StatusInconclusive}
			continue
		}
		if strings.TrimSpace(row.Actual) == "" || strings.TrimSpace(row.Unit) == "" ||
			row.PackageDigest != built.PackageDigest || row.FixtureDigest != probe.FixtureDigest ||
			!orderV2QualifDigest(row.ProofDigest) {
			return nil, fmt.Errorf("%w: verifier observation %q is not bound to the approved installation", ErrOrderV2Qualification, id)
		}
		proof, err := orderReadArtifact(ctx, sb, evidence.OrderV2ProofName(id))
		if err != nil || digestOfBytes(proof) != row.ProofDigest {
			return nil, fmt.Errorf("%w: verifier observation %q proof is missing or substituted", ErrOrderV2Qualification, id)
		}
		fixture, err := orderReadArtifact(ctx, sb, evidence.OrderV2FixtureName(id))
		if err != nil || digestOfBytes(fixture) != probe.FixtureDigest {
			return nil, fmt.Errorf("%w: verifier observation %q fixture is missing or substituted", ErrOrderV2Qualification, id)
		}
		status := orderV2QualifMeasuredStatus(plan.scope.Checks[probe.Check], row.Actual, row.Unit)
		if row.Status == evidence.OrderV2StatusInconclusive {
			status = evidence.OrderV2StatusInconclusive
		}
		seen[id] = orderV2QualifSeen{ID: id, Check: probe.Check, Status: status, Actual: row.Actual, Unit: row.Unit, Fixture: fixture, RawProof: proof, Proof: proof}
	}
	for id := range rows {
		if _, ok := expected[id]; !ok {
			return nil, fmt.Errorf("%w: verifier returned an unexpected observation %q", ErrOrderV2Qualification, id)
		}
	}
	return seen, nil
}

func orderV2QualifObserveCapture(ctx context.Context, sb sandbox.Sandbox, plan *orderV2QualifPlan, targetCube, challenge string, built orderV2QualifBuilt) (map[string]orderV2QualifSeen, error) {
	if err := orderV2QualifTransferEnvironment(ctx, sb, plan); err != nil {
		return nil, err
	}
	manifest := map[string]string{"package.bin": built.PackageDigest}
	if err := orderV2QualifWrite(ctx, sb, "/workspace/package.bin", built.Package, built.PackageDigest); err != nil {
		return nil, err
	}
	input := orderV2QualifCaptureInput{TargetCubeID: targetCube, Challenge: challenge, Manifest: manifest, Checks: plan.captureChecks}
	raw, err := plan.programs[evidence.OrderV2PhaseCapture].run(ctx, sb, input)
	if err != nil {
		return nil, fmt.Errorf("%w: capture phase failed: %v", ErrOrderV2Qualification, err)
	}
	var report orderV2QualifCaptureReport
	if !orderProgramOutput(raw, &report) || report.TargetCubeID != targetCube || report.Challenge != challenge {
		return nil, fmt.Errorf("%w: invalid, stale or unbound capture observations", ErrOrderV2Qualification)
	}
	rows := map[string]orderV2QualifCapture{}
	for _, row := range report.Captures {
		if _, exists := rows[row.ID]; exists {
			return nil, fmt.Errorf("%w: repeated capture observation", ErrOrderV2Qualification)
		}
		rows[row.ID] = row
	}
	expected := map[string]orderV2QualifProbe{}
	for _, probe := range plan.captureChecks {
		expected[probe.ID] = probe
	}
	seen := map[string]orderV2QualifSeen{}
	for id, probe := range expected {
		row, ok := rows[id]
		if !ok {
			seen[id] = orderV2QualifSeen{ID: id, Check: probe.Check, Status: evidence.OrderV2StatusMissing}
			continue
		}
		if row.Check != probe.Check {
			return nil, fmt.Errorf("%w: capture observation %q differs from its approved check", ErrOrderV2Qualification, id)
		}
		if row.Status != "" && row.Status != evidence.OrderV2StatusInconclusive {
			return nil, fmt.Errorf("%w: capture observation %q is a verdict, not a measurement", ErrOrderV2Qualification, id)
		}
		if row.Status == evidence.OrderV2StatusInconclusive && row.Actual == "" && row.Unit == "" && row.RawDigest == "" {
			seen[id] = orderV2QualifSeen{ID: id, Check: probe.Check, Status: evidence.OrderV2StatusInconclusive}
			continue
		}
		if strings.TrimSpace(row.Actual) == "" || strings.TrimSpace(row.Unit) == "" ||
			row.PackageDigest != built.PackageDigest || row.FixtureDigest != probe.FixtureDigest ||
			!orderV2QualifRawFile(row.RawFile) || !orderV2QualifDigest(row.RawDigest) {
			return nil, fmt.Errorf("%w: capture observation %q is not bound to the approved installation", ErrOrderV2Qualification, id)
		}
		fixture, err := orderReadArtifact(ctx, sb, evidence.OrderV2FixtureName(id))
		if err != nil || digestOfBytes(fixture) != probe.FixtureDigest {
			return nil, fmt.Errorf("%w: capture observation %q fixture is missing or substituted", ErrOrderV2Qualification, id)
		}
		rawProof, err := orderReadArtifact(ctx, sb, row.RawFile)
		if err != nil || digestOfBytes(rawProof) != row.RawDigest {
			return nil, fmt.Errorf("%w: capture observation %q raw proof is missing or substituted", ErrOrderV2Qualification, id)
		}
		derivative := evidence.OrderV2MediaName(id, "png")
		rawReport, err := plan.pins.Sanitizer.run(ctx, sb, orderV2QualifSanitizeInput{
			Criterion: id, RawFile: row.RawFile, RawDigest: row.RawDigest, Derivative: derivative,
		})
		if err != nil {
			return nil, fmt.Errorf("%w: media sanitizer failed: %v", ErrOrderV2Qualification, err)
		}
		var sanitized orderV2QualifSanitizeReport
		if !orderProgramOutput(rawReport, &sanitized) || sanitized.Derivative != derivative ||
			!orderV2QualifDigest(sanitized.SanitizedDigest) || sanitized.Redactions < 1 {
			return nil, fmt.Errorf("%w: media was not sanitized by the approved program", ErrOrderV2Qualification)
		}
		derivativeBytes, err := orderReadArtifact(ctx, sb, derivative)
		if err != nil || digestOfBytes(derivativeBytes) != sanitized.SanitizedDigest {
			return nil, fmt.Errorf("%w: sanitized media derivative is missing or substituted", ErrOrderV2Qualification)
		}
		if sanitized.SanitizedDigest == row.RawDigest || digestOfBytes(derivativeBytes) == digestOfBytes(rawProof) {
			return nil, fmt.Errorf("%w: media derivative is the unredacted raw proof", ErrOrderV2Qualification)
		}
		status := orderV2QualifMeasuredStatus(plan.scope.Checks[probe.Check], row.Actual, row.Unit)
		if row.Status == evidence.OrderV2StatusInconclusive {
			status = evidence.OrderV2StatusInconclusive
		}
		seen[id] = orderV2QualifSeen{
			ID: id, Check: probe.Check, Status: status, Actual: row.Actual, Unit: row.Unit,
			Fixture: fixture, RawProof: rawProof,
			Media: &orderV2QualifMedia{ID: "media-" + id, Derivative: derivative, Sanitized: derivativeBytes, Redactions: sanitized.Redactions},
		}
	}
	for id := range rows {
		if _, ok := expected[id]; !ok {
			return nil, fmt.Errorf("%w: capture returned an unexpected observation %q", ErrOrderV2Qualification, id)
		}
	}
	return seen, nil
}

func orderV2QualifAssemble(plan *orderV2QualifPlan, built orderV2QualifBuilt, challenge, targetCube string, observed map[string]orderV2QualifSeen) (orderV2QualifAssembled, error) {
	assembled := orderV2QualifAssembled{
		Attachments: map[string][]byte{}, Manifest: map[string]string{},
		ProofManifest: map[string]string{}, RawMedia: map[string][]byte{},
	}
	var rawMediaBytes int64
	add := func(name string, data []byte) error {
		if len(data) == 0 || int64(len(data)) > evidence.MaxAttachmentBytes || orderV2QualifPath("attachment", name) != nil {
			return fmt.Errorf("%w: evidence file %q is empty, oversized or unsafe", ErrOrderV2Qualification, name)
		}
		if _, exists := assembled.Attachments[name]; exists {
			return fmt.Errorf("%w: repeated evidence file %q", ErrOrderV2Qualification, name)
		}
		assembled.Attachments[name] = data
		assembled.Manifest[name] = digestOfBytes(data)
		return nil
	}
	for _, name := range plan.scope.Files {
		data, ok := orderV2QualifFileData(plan, built, name)
		if !ok {
			return assembled, fmt.Errorf("%w: required file %q has no trusted source", ErrOrderV2Qualification, name)
		}
		if err := orderV2QualifDocument(name, data); err != nil {
			return assembled, err
		}
		if err := add(name, data); err != nil {
			return assembled, err
		}
	}
	for _, repository := range slices.Sorted(maps.Keys(plan.repoPatches)) {
		if err := add(evidence.OrderV2SourcePatchName(repository), plan.repoPatches[repository]); err != nil {
			return assembled, err
		}
	}
	for _, task := range plan.scope.Tasks {
		if err := add(evidence.OrderV2AttemptPatchName(task.ID), plan.attemptPatches[task.ID]); err != nil {
			return assembled, err
		}
	}
	for _, obligation := range plan.scope.Obligations {
		check := plan.scope.Checks[obligation.Check]
		result := evidence.OrderV2Result{
			ID: obligation.ID, Check: obligation.Check, PackageDigest: built.PackageDigest,
			TargetCubeID: targetCube, Challenge: challenge,
		}
		if check.Family == evidence.OrderV2FamilyManual {
			result.Status = evidence.OrderV2StatusPendingHuman
			assembled.Results = append(assembled.Results, result)
			continue
		}
		row, ok := observed[obligation.ID]
		if !ok {
			row = orderV2QualifSeen{ID: obligation.ID, Check: obligation.Check, Status: evidence.OrderV2StatusMissing}
		}
		if row.ID != obligation.ID || row.Check != obligation.Check {
			return assembled, fmt.Errorf("%w: observation differs from its obligation", ErrOrderV2Qualification)
		}
		switch {
		case row.Status == evidence.OrderV2StatusMissing:
			result.Status = evidence.OrderV2StatusMissing
		case row.Status == evidence.OrderV2StatusInconclusive && len(row.RawProof) == 0:
			result.Status = evidence.OrderV2StatusInconclusive
		default:
			if row.Status != evidence.OrderV2StatusPass && row.Status != evidence.OrderV2StatusFail &&
				row.Status != evidence.OrderV2StatusInconclusive {
				return assembled, fmt.Errorf("%w: observation %q has an unknown status", ErrOrderV2Qualification, obligation.ID)
			}
			if len(row.RawProof) == 0 || len(row.Fixture) == 0 || strings.TrimSpace(row.Actual) == "" || strings.TrimSpace(row.Unit) == "" {
				return assembled, fmt.Errorf("%w: measured observation %q is incomplete", ErrOrderV2Qualification, obligation.ID)
			}
			if digestOfBytes(row.Fixture) != check.FixtureDigest {
				return assembled, fmt.Errorf("%w: observation %q fixture digest differs from the approved check", ErrOrderV2Qualification, obligation.ID)
			}
			matches := row.Actual == check.Expected && row.Unit == check.Unit
			if row.Status == evidence.OrderV2StatusPass && !matches || row.Status == evidence.OrderV2StatusFail && matches {
				return assembled, fmt.Errorf("%w: observation %q contradicts the approved measurement", ErrOrderV2Qualification, obligation.ID)
			}
			result.Status, result.Actual, result.Unit = row.Status, row.Actual, row.Unit
			result.FixtureDigest, result.ToolDigest = check.FixtureDigest, check.ToolDigest
			result.RawProofDigest = digestOfBytes(row.RawProof)
			assembled.ProofManifest[obligation.ID] = result.RawProofDigest
			switch check.Family {
			case evidence.OrderV2FamilyProgrammatic:
				if len(row.Proof) == 0 || digestOfBytes(row.Proof) != result.RawProofDigest {
					return assembled, fmt.Errorf("%w: observation %q raw proof is unbound", ErrOrderV2Qualification, obligation.ID)
				}
				result.Proof = evidence.OrderV2ProofName(obligation.ID)
				if err := add(result.Proof, row.Proof); err != nil {
					return assembled, err
				}
			case evidence.OrderV2FamilyVisible:
				if row.Media == nil || !orderV2QualifName.MatchString(row.Media.ID) ||
					row.Media.ID != "media-"+obligation.ID || row.Media.Redactions < 1 ||
					row.Media.Derivative != evidence.OrderV2MediaName(obligation.ID, "png") || len(row.Media.Sanitized) == 0 {
					return assembled, fmt.Errorf("%w: visible observation %q has no bounded sanitized media", ErrOrderV2Qualification, obligation.ID)
				}
				sanitizedDigest := digestOfBytes(row.Media.Sanitized)
				if sanitizedDigest == result.RawProofDigest {
					return assembled, fmt.Errorf("%w: visible observation %q media is the raw proof", ErrOrderV2Qualification, obligation.ID)
				}
				result.MediaRef = row.Media.ID
				if err := add(row.Media.Derivative, row.Media.Sanitized); err != nil {
					return assembled, err
				}
				assembled.Media = append(assembled.Media, evidence.OrderV2MediaBinding{
					ID: row.Media.ID, Result: obligation.ID, TargetCubeID: targetCube, Challenge: challenge,
					PackageDigest: built.PackageDigest, Criterion: obligation.ID, FixtureDigest: check.FixtureDigest,
					RawProofDigest: result.RawProofDigest, SanitizedDigest: sanitizedDigest,
					Derivative: row.Media.Derivative, SanitizerDigest: plan.scope.Programs.Sanitizer,
					Redactions: row.Media.Redactions,
				})
				assembled.RawMedia[obligation.ID] = row.RawProof
				rawMediaBytes += int64(len(row.RawProof))
				if rawMediaBytes > orderV2QualifMaxRawMediaBytes {
					return assembled, fmt.Errorf("%w: private raw media exceeds its storage bound", ErrOrderV2Qualification)
				}
			default:
				return assembled, fmt.Errorf("%w: observation %q has an unsupported check family", ErrOrderV2Qualification, obligation.ID)
			}
			if err := add(evidence.OrderV2FixtureName(obligation.ID), row.Fixture); err != nil {
				return assembled, err
			}
		}
		assembled.Results = append(assembled.Results, result)
	}
	for id := range observed {
		found := slices.ContainsFunc(plan.scope.Obligations, func(o evidence.OrderV2Obligation) bool { return o.ID == id })
		if !found {
			return assembled, fmt.Errorf("%w: unexpected observation %q", ErrOrderV2Qualification, id)
		}
	}
	if len(assembled.Manifest) > plan.scope.Limits.AttachmentFiles {
		return assembled, fmt.Errorf("%w: evidence exceeds the authorized file count", ErrOrderV2Qualification)
	}
	var total int64
	for _, data := range assembled.Attachments {
		total += int64(len(data))
	}
	if total > plan.scope.Limits.AttachmentBytes {
		return assembled, fmt.Errorf("%w: evidence exceeds the authorized export size", ErrOrderV2Qualification)
	}
	for _, media := range assembled.Media {
		for _, digest := range assembled.Manifest {
			if digest == media.RawProofDigest {
				return assembled, fmt.Errorf("%w: raw media proof was exported", ErrOrderV2Qualification)
			}
		}
	}
	return assembled, nil
}

// orderV2QualifPhases reserves and verifies every required phase before the
// candidate is sealed: exact set, order, distinct guests, program binding,
// challenge binding, package input and confirmed cleanup.
func orderV2QualifPhases(plan *orderV2QualifPlan, challenge string, runs map[string]orderV2QualifPhaseRun, packageDigest, builderInputDigest string) (map[string]evidence.OrderV2PhaseReceipt, error) {
	if len(runs) != len(plan.scope.Phases) {
		return nil, fmt.Errorf("%w: the qualification did not reserve exactly the required phases", ErrOrderV2Qualification)
	}
	inputDigest := map[string]string{
		evidence.OrderV2PhaseBuilder:  builderInputDigest,
		evidence.OrderV2PhaseTarget:   packageDigest,
		evidence.OrderV2PhaseVerifier: packageDigest,
		evidence.OrderV2PhaseCapture:  packageDigest,
	}
	cubes := map[string]bool{}
	now := time.Now().UTC()
	var previousEnd time.Time
	phases := map[string]evidence.OrderV2PhaseReceipt{}
	for _, phase := range plan.scope.Phases {
		run, ok := runs[phase]
		if !ok || run.CubeID == "" || cubes[run.CubeID] {
			return nil, fmt.Errorf("%w: phase %q has no distinct guest", ErrOrderV2Qualification, phase)
		}
		cubes[run.CubeID] = true
		if run.Started.IsZero() || run.Ended.IsZero() || run.Ended.Before(run.Started) || run.Ended.After(now) {
			return nil, fmt.Errorf("%w: phase %q has invalid times", ErrOrderV2Qualification, phase)
		}
		if !previousEnd.IsZero() && run.Started.Before(previousEnd) {
			return nil, fmt.Errorf("%w: phase %q starts before the prior phase ends", ErrOrderV2Qualification, phase)
		}
		previousEnd = run.Ended
		phases[phase] = evidence.OrderV2PhaseReceipt{
			Phase: phase, CubeID: run.CubeID, Challenge: challenge,
			ProgramDigest: plan.programs[phase].Digest, InputDigest: inputDigest[phase],
			Outcome: evidence.OrderV2PhasePass, Cleanup: true, Fresh: true,
			StartedAt: run.Started, EndedAt: run.Ended,
		}
	}
	return phases, nil
}

// orderV2QualifRisk evaluates cumulative captured paths independently of the
// product outcome using the shared KTD8 helper. A failed check can never hide
// path risk, and an unusable tier or vote grant holds the candidate.
func (d *V2Desk) orderV2QualifRisk(plan *orderV2QualifPlan) (RiskDecision, bool, string) {
	snapshot := d.cfg.RiskPolicySnapshot(d.policy.RiskPolicy)
	admission := V2EvaluateCapturedRisk(snapshot, d.policy.WorkType, d.policy.Project, d.policy.Environment,
		slices.Clone(plan.changedPaths), V2RiskGrant{MaxRisk: string(plan.authorization.MaxRisk), Votes: plan.authorization.Votes})
	return admission.Decision, admission.Admitted, admission.Hold
}

func orderV2QualifDecision(plan *orderV2QualifPlan, results []evidence.OrderV2Result, verdict evidence.OrderV2Verdict, risk RiskDecision, admitted bool, riskHold string) OrderV2QualifyDecision {
	decision := OrderV2QualifyDecision{Risk: risk}
	productVerified := true
	missing, inconclusive, failed := false, false, false
	for _, result := range results {
		switch result.Status {
		case evidence.OrderV2StatusPass, evidence.OrderV2StatusPendingHuman:
		case evidence.OrderV2StatusFail:
			failed, productVerified = true, false
		case evidence.OrderV2StatusMissing:
			missing, productVerified = true, false
		case evidence.OrderV2StatusInconclusive:
			inconclusive, productVerified = true, false
		default:
			productVerified = false
		}
	}
	decision.ProductVerified = productVerified
	switch {
	case !admitted:
		decision.NeedsAuthorization = true
		decision.Hold = "cumulative captured path risk is not authorized: " + riskHold
	case missing || inconclusive:
		decision.Hold = "required machine evidence is missing or inconclusive"
	case failed:
		switch {
		case plan.authorization.RepairAttempts < 0:
			decision.Hold = "the remaining repair allowance cannot be determined"
		case plan.authorization.RepairAttempts >= plan.scope.Limits.RepairAttempts:
			decision.Hold = "the product check failed and the repair limit is exhausted"
		default:
			decision.ReworkEligible = true
			decision.Hold = "the product check failed within the authorized repair limit"
		}
	case !verdict.Trusted || !verdict.Integrity || !verdict.Complete || !verdict.MachineReady:
		decision.Hold = "the sealed evidence is not machine ready"
	default:
		decision.Ready = true
	}
	return decision
}

func orderV2QualifFileData(plan *orderV2QualifPlan, built orderV2QualifBuilt, name string) ([]byte, bool) {
	switch name {
	case "package.bin":
		return built.Package, true
	case evidence.OrderV2TrialInstructionsFile:
		return plan.trialDocument, true
	}
	if data, ok := built.Documents[name]; ok {
		return data, true
	}
	if data, ok := plan.documents[name]; ok {
		return data, true
	}
	for repository, patch := range plan.repoPatches {
		if name == evidence.OrderV2SourcePatchName(repository) {
			return patch, true
		}
	}
	for task, patch := range plan.attemptPatches {
		if name == evidence.OrderV2AttemptPatchName(task) {
			return patch, true
		}
	}
	return nil, false
}

func orderV2QualifMeasuredStatus(check evidence.OrderV2Check, actual, unit string) string {
	if actual == check.Expected && unit == check.Unit {
		return evidence.OrderV2StatusPass
	}
	return evidence.OrderV2StatusFail
}

func orderV2QualifDocument(name string, data []byte) error {
	if len(data) == 0 || int64(len(data)) > evidence.MaxAttachmentBytes {
		return fmt.Errorf("%w: required file %q is empty or oversized", ErrOrderV2Qualification, name)
	}
	document := bytes.TrimSpace(data)
	switch {
	case strings.HasSuffix(name, ".json"):
		if !json.Valid(document) || len(document) < 2 || document[0] != '{' ||
			len(bytes.TrimSpace(document[1:len(document)-1])) == 0 {
			return fmt.Errorf("%w: required document %q is incomplete", ErrOrderV2Qualification, name)
		}
	case strings.HasSuffix(name, ".md"):
		if len(document) == 0 {
			return fmt.Errorf("%w: required document %q is empty", ErrOrderV2Qualification, name)
		}
	}
	return nil
}

// orderV2QualifPatchChanges extracts every path a unified diff touches,
// including both sides of renames. A malformed header fails closed.
func orderV2QualifPatchChanges(patch []byte) ([]orderV2QualifChange, error) {
	if len(patch) == 0 || !bytes.HasPrefix(patch, []byte("diff --git ")) {
		return nil, fmt.Errorf("%w: captured change is not a patch", ErrOrderV2Qualification)
	}
	var changes []orderV2QualifChange
	index := -1
	for _, line := range strings.Split(string(patch), "\n") {
		switch {
		case strings.HasPrefix(line, "diff --git "):
			before, after, err := orderV2QualifPair(strings.TrimPrefix(line, "diff --git "))
			if err != nil {
				return nil, err
			}
			changes = append(changes, orderV2QualifChange{Before: before, After: after})
			index = len(changes) - 1
		case strings.HasPrefix(line, "--- ") && index >= 0:
			if strings.TrimSpace(strings.TrimPrefix(line, "--- ")) == "/dev/null" {
				changes[index].Before = ""
			}
		case strings.HasPrefix(line, "+++ ") && index >= 0:
			if strings.TrimSpace(strings.TrimPrefix(line, "+++ ")) == "/dev/null" {
				changes[index].After = ""
			}
		}
	}
	if len(changes) == 0 || slices.ContainsFunc(changes, func(c orderV2QualifChange) bool { return c.Before == "" && c.After == "" }) {
		return nil, fmt.Errorf("%w: captured change has no usable diff header", ErrOrderV2Qualification)
	}
	return changes, nil
}

func orderV2QualifPair(value string) (before, after string, err error) {
	value = strings.TrimSpace(value)
	if strings.HasPrefix(value, `"`) {
		return "", "", fmt.Errorf("%w: quoted diff paths are not supported", ErrOrderV2Qualification)
	}
	parts := strings.SplitN(value, " ", 2)
	if len(parts) != 2 {
		return "", "", fmt.Errorf("%w: malformed diff header", ErrOrderV2Qualification)
	}
	trim := func(candidate string) string {
		candidate = strings.TrimPrefix(strings.TrimPrefix(candidate, "a/"), "b/")
		return candidate
	}
	before, after = trim(parts[0]), trim(parts[1])
	if before == "" || before == "/dev/null" {
		before = ""
	}
	if after == "" || after == "/dev/null" {
		after = ""
	}
	return before, after, nil
}

func orderV2QualifPath(field, value string) error {
	if value == "" || len(value) > 1024 || strings.HasPrefix(value, "/") || strings.HasPrefix(value, "./") ||
		strings.HasSuffix(value, "/") || strings.Contains(value, "\\") {
		return fmt.Errorf("%w: %s %q is not a clean relative path", ErrOrderV2Qualification, field, value)
	}
	for _, segment := range strings.Split(value, "/") {
		if segment == "" || segment == "." || segment == ".." || strings.ContainsFunc(segment, unicode.IsControl) {
			return fmt.Errorf("%w: %s %q is not a clean relative path", ErrOrderV2Qualification, field, value)
		}
	}
	return nil
}

func orderV2QualifProjectionPath(value string) error {
	if err := orderV2QualifPath("projection file", value); err != nil {
		return err
	}
	for _, segment := range strings.Split(value, "/") {
		if segment == ".git" {
			return fmt.Errorf("%w: projection file %q exposes Git metadata", ErrOrderV2Qualification, value)
		}
	}
	return nil
}

// orderV2QualifFileName keeps the operator's required-file set away from
// hidden names and the fixed evidence names this package derives.
func orderV2QualifFileName(name string) bool {
	for _, segment := range strings.Split(name, "/") {
		if strings.HasPrefix(segment, ".") {
			return false
		}
	}
	base := path.Base(name)
	return !slices.ContainsFunc(orderV2QualifReservedPrefixes, func(prefix string) bool { return strings.HasPrefix(base, prefix) })
}

func orderV2QualifRawFile(name string) bool {
	return name != "" && len(name) <= 128 && !strings.Contains(name, "/") &&
		orderV2QualifName.MatchString(name) && strings.HasPrefix(name, "raw-")
}

func orderV2QualifWithin(roots []string, target string) bool {
	return slices.ContainsFunc(roots, func(root string) bool {
		return target == root || strings.HasPrefix(target, root+"/")
	})
}

func orderV2QualifDigest(value string) bool {
	return evidenceDigestShapePattern.MatchString(value)
}

func orderV2QualifSameSet(left, right map[string]bool) bool {
	if len(left) != len(right) {
		return false
	}
	for key := range left {
		if !right[key] {
			return false
		}
	}
	return true
}

func orderV2QualifSameJSON(left, right any) bool {
	first, firstErr := evidence.Canonicalize(orderJSON(left))
	second, secondErr := evidence.Canonicalize(orderJSON(right))
	return firstErr == nil && secondErr == nil && bytes.Equal(first, second)
}

func orderV2QualifObligation(scope evidence.OrderV2Scope, id string) (evidence.OrderV2Obligation, bool) {
	for _, obligation := range scope.Obligations {
		if obligation.ID == id {
			return obligation, true
		}
	}
	return evidence.OrderV2Obligation{}, false
}
