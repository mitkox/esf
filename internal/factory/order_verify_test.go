package factory

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mitkox/esf/internal/evidence"
	"github.com/mitkox/esf/internal/ordertest"
	"github.com/mitkox/esf/internal/repository"
	"github.com/mitkox/esf/internal/sandbox"
	"github.com/mitkox/esf/internal/spec"
)

func TestOrderQualificationAncestors(t *testing.T) {
	graph := []spec.Task{
		{ID: "base", Item: spec.Item{Repository: "api"}},
		{ID: "unrelated", Item: spec.Item{Repository: "api"}},
		{ID: "adapter", Item: spec.Item{Repository: "client", Depends: []string{"base"}}, Ancestors: []string{"base"}},
		{ID: "worker", Item: spec.Item{Repository: "api"}},
		{ID: "join", Item: spec.Item{Repository: "api", Depends: []string{"adapter", "worker"}}, Ancestors: []string{"base", "adapter", "worker"}},
	}
	if got := orderRepoAncestors(graph, graph[4]); !slices.Equal(got, []string{"base", "worker"}) {
		t.Fatalf("incorrect repository predecessors: %v", got)
	}
}

func TestOrderQualification(t *testing.T) {
	remote, base := publicationTestRepositoryWithContent(t, "A,A\n")
	initial := runPublicationGit(t, remote, "rev-parse", "HEAD^{tree}")
	capture := capturePublication(t, remote, base, func(t *testing.T, dir string) {
		if err := os.WriteFile(filepath.Join(dir, "service.go"), []byte("A,B\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}, true)
	const source = "https://github.com/acme/api"
	for _, tc := range []struct{ fault, status string }{
		{"fixed", "PASS"}, {"restart loses B", "FAIL"}, {"incorrect unit", "FAIL"}, {"omitted test", "MISSING"},
		{"unmodified", ""}, {"wrong tree", ""}, {"outside scope", ""}, {"altered package", ""}, {"missing SBOM", ""}, {"invalid SBOM", ""},
		{"omitted feedback", "PASS"}, {"duplicated field", ""}, {"verdict instead of measurement", ""},
		{"old target", ""}, {"repeated check", ""}, {"wrong check", ""}, {"wrong fixture", ""}, {"wrong package", ""}, {"empty proof", ""}, {"substituted proof", ""}, {"old challenge", ""},
	} {
		t.Run(tc.fault, func(t *testing.T) {
			d := testOrderDesk(t)
			socketDir, err := os.MkdirTemp("", "esf-")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.RemoveAll(socketDir) })
			r := OrderRuntime{Template: "trusted", UID: 1000, TimeoutSeconds: 30, AllowOut: []string{"approved.test"},
				ObserverKey: d.journal.pub, SocketPath: filepath.Join(socketDir, "observer.sock"), ControlURL: "https://allowed.test/health", PolicyDigest: digestOf("policy"),
				Builder: OrderProgram{"/opt/build", digestOf("build")}, Installer: OrderProgram{"/opt/install", digestOf("install")}, Verifier: OrderProgram{"/opt/verify", digestOf("verify")}}
			d.policy.Runtime = r
			d.policy.Repositories = map[string]OrderRepository{"api": {Source: source, Base: base, Slug: "acme/api"}}
			d.cfg.Orders.Repositories = []string{source}
			check := spec.Check{Expected: "A,B", Unit: "keys", FixtureDigest: digestOfBytes([]byte("replay-after-restart")), ToolDigest: r.Verifier.Digest, Mandatory: true}
			d.policy.Catalog.Checks = map[string]spec.Check{"replay": check}
			s := WorkOrder{ID: "meter", Project: d.policy.Project, Generation: 1, Stage: "Running", Policy: digestOf(d.policy),
				Draft: spec.Draft{Graph: []spec.Task{{ID: "storage", Item: spec.Item{Repository: "api", Paths: []string{"service.go"}}}},
					Proposal: spec.Proposal{Criteria: []spec.Criterion{{ID: "unique", Check: "replay", Expected: "A,B", Unit: "keys"}}}},
				Feedback: []OrderFeedback{{ID: "manual", ManualRole: "operator", Rubric: "check recovery instructions"}}}
			delta := repository.OrderDelta{ItemID: "storage", InputTree: initial, OutputTree: capture.tree,
				Patch: capture.patch, PatchSHA256: strings.TrimPrefix(capture.digest, "sha256:"), AllowedPaths: []string{"service.go"}, Paths: []string{"service.go"}}
			switch tc.fault {
			case "omitted feedback":
				s.Feedback = append(s.Feedback, OrderFeedback{ID: "bySite", Item: "storage", Check: "replay", Option: "B"})
			case "unmodified":
				delta.Patch = nil
			case "wrong tree":
				delta.OutputTree = initial
			case "outside scope":
				s.Draft.Graph[0].Paths = []string{"elsewhere"}
			}
			f := &qualificationProvider{Fake: sandbox.NewFake(), t: t, d: d, remote: remote, fault: tc.fault}
			runtime := &Runtime{Provider: f, Repos: repository.New([]string{source})}
			before := orderJSON(s)
			candidate, err := d.qualify(t.Context(), runtime, s, map[string]repository.OrderDelta{"storage": delta})
			if !bytes.Equal(before, orderJSON(s)) || len(f.Live()) != 0 {
				t.Fatal("mutated the order or left an active sandbox")
			}
			if tc.status == "" {
				if err == nil {
					t.Fatalf("untrustworthy qualification accepted: %+v", candidate)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(f.Created()) != 3 || len(candidate.Results) != 1+len(s.Feedback) || !bytes.Contains(candidate.Details, []byte(capture.tree)) {
				t.Fatalf("missing qualification record: %+v", candidate)
			}
			if tc.fault == "omitted feedback" && (candidate.Results[2].ID != "bySite" || candidate.Results[2].Status != "MISSING") {
				t.Fatalf("dropped feedback did not block readiness: %+v", candidate.Results)
			}
			row, manual := candidate.Results[0], candidate.Results[1]
			if row.ID != "unique" || row.Status != tc.status || manual.ID != "manual" || manual.Status != "PENDING_HUMAN" || manual.Proof != "" {
				t.Fatalf("wrong outcomes: %+v", candidate.Results)
			}
			for _, name := range []string{"package.bin", "sbom.json", "provenance.json", "reproduction.json", "rollback.md", "runbook.md", "source-api.patch"} {
				b, err := d.blob(s, candidate.Manifest[name])
				if err != nil || name == "source-api.patch" && !bytes.Equal(b, capture.patch) || name == "package.bin" && string(b) != "A,B\n" {
					t.Fatalf("missing or unbound %s: %v", name, err)
				}
			}
			if tc.status == "MISSING" {
				return
			}
			var obs struct{ Actual, Unit, PackageDigest, FixtureDigest, ToolDigest string }
			if json.Unmarshal(row.Details, &obs) != nil || obs.Actual != f.actual || obs.Unit == "" || obs.PackageDigest != candidate.Manifest["package.bin"] || obs.ToolDigest != r.Verifier.Digest || obs.FixtureDigest != check.FixtureDigest {
				t.Fatalf("unbound observation: %s", row.Details)
			}
			raw, err := d.blob(s, candidate.Manifest[row.Proof])
			if err != nil || string(raw) != "read keys: "+f.actual {
				t.Fatalf("wrong raw evidence %q: %v", raw, err)
			}
		})
	}
}

// Real Git runs against a private clone. Simulate the external observer and
// operator programs, keeping each guest's files in its own workspace.
type qualificationProvider struct {
	*sandbox.Fake
	meterKey                      ed25519.PrivateKey
	plan                          string
	planCalls                     int
	t                             *testing.T
	d                             *OrderDesk
	remote, fault, target, actual string
}

type qualificationGuest struct {
	sandbox.Sandbox
	root string
}

func (g qualificationGuest) ReadFile(_ context.Context, name string) ([]byte, error) {
	return os.ReadFile(filepath.Join(g.root, name))
}
func (g qualificationGuest) WriteFile(_ context.Context, name string, b []byte) error {
	return os.WriteFile(filepath.Join(g.root, name), b, 0600)
}

func (p *qualificationProvider) Create(ctx context.Context, spec sandbox.Spec) (sandbox.Sandbox, error) {
	t, r := p.t, p.d.policy.Runtime
	sb, err := p.Fake.Create(ctx, spec)
	if err != nil {
		return nil, err
	}
	g := qualificationGuest{sb, t.TempDir()}
	if err := os.Mkdir(filepath.Join(g.root, "workspace"), 0700); err != nil {
		t.Fatal(err)
	}
	events := make(chan isolationObservation, 3)
	_ = os.Remove(r.SocketPath)
	key := p.meterKey
	if key == nil {
		key = p.d.journal.key
	}
	var onFinish func()
	if p.meterKey != nil {
		onFinish = func() {
			if spec.Metadata["purpose"] == "target" && slices.Contains(p.Live(), sb.ID()) {
				t.Error("target still serving when meter closed")
			}
		}
	}
	serveIsolationProbe(t, r.SocketPath, r.PolicyDigest, key, events, "none", onFinish)
	p.ExecuteFunc = func(cmd sandbox.Command) (sandbox.Execution, error) {
		out := func(v string) (sandbox.Execution, error) { return sandbox.Execution{Stdout: v}, nil }
		switch cmd.Argv[0] {
		case "id":
			return out("1000")
		case "curl":
			port, err := strconv.Atoi(cmd.Argv[slices.Index(cmd.Argv, "--local-port")+1])
			if err != nil {
				t.Fatal(err)
			}
			url := cmd.Argv[len(cmd.Argv)-1]
			verdict := "deny"
			if url == r.ControlURL {
				verdict = "allow"
			}
			events <- isolationObservation{Target: isolationTarget{URL: url, SourcePort: port}, Verdict: verdict, At: time.Now().UTC()}
			if verdict == "allow" {
				return out("204 1")
			}
			return sandbox.Execution{ExitCode: 7, Stdout: "000 0"}, nil
		case "/opt/fixture":
			return sandbox.Execution{}, runFixtureAgent(ctx, g, cmd)
		case "sha256sum":
			if cmd.Argv[2] == "/opt/fixture" {
				return out(strings.TrimPrefix(digestOf("agent"), "sha256:") + "  /opt/fixture")
			}
			for _, program := range []OrderProgram{r.Builder, r.Installer, r.Verifier, r.Planner} {
				if cmd.Argv[2] == program.Path {
					return out(strings.TrimPrefix(program.Digest, "sha256:") + "  " + program.Path)
				}
			}
		case r.Planner.Path:
			p.planCalls++
			return out(p.plan)
		case r.Builder.Path, r.Installer.Path, r.Verifier.Path:
			input, err := g.ReadFile(ctx, cmd.StdinPath)
			if err != nil {
				t.Fatal(err)
			}
			return out(p.program(ctx, g, cmd.Argv[0], input))
		}
		args := slices.Clone(cmd.Argv)
		for i, a := range args {
			a = strings.ReplaceAll(a, "/workspace/", g.root+"/workspace/")
			if a == "/workspace" {
				a = g.root + a
			}
			if a == "https://github.com/acme/api" {
				a = p.remote
			}
			args[i] = a
		}
		c := ordertest.LocalCommand(ctx, args)
		c.Dir = filepath.Join(g.root, cmd.Dir)
		data, err := c.Output()
		if err != nil {
			return sandbox.Execution{ExitCode: 1}, err
		}
		return out(string(data))
	}
	return g, nil
}

func (p *qualificationProvider) program(ctx context.Context, g qualificationGuest, tool string, input []byte) string {
	t := p.t
	read := func(name string) []byte {
		b, err := g.ReadFile(ctx, name)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	write := func(name string, b []byte) {
		if err := g.WriteFile(ctx, "/workspace/"+name, b); err != nil {
			t.Fatal(err)
		}
	}
	switch tool {
	case "/opt/build":
		var req struct {
			Repositories map[string]struct{ Dir, Base, Tree string }
		}
		if err := decodeOrder(input, &req); err != nil {
			t.Fatal(err)
		}
		pkg := read(req.Repositories["api"].Dir + "/service.go")
		write("package.bin", pkg)
		if p.fault == "altered package" {
			write("package.bin", []byte("different"))
		}
		for _, name := range []string{"sbom.json", "provenance.json", "reproduction.json", "runbook.md", "rollback.md"} {
			if p.fault != "missing SBOM" || name != "sbom.json" {
				write(name, []byte(fmt.Sprintf("{\"doc\":%q}", name)))
			}
		}
		if p.fault == "invalid SBOM" {
			write("sbom.json", []byte("unchecked"))
		}
		return string(orderJSON(map[string]string{"PackageDigest": digestOfBytes(pkg)}))
	case "/opt/install":
		pkg := read("/workspace/package.bin")
		if entries, err := os.ReadDir(filepath.Join(g.root, "workspace")); err != nil || len(entries) != 2 {
			t.Fatalf("target should have only package and installer input, got %v, %v", entries, err)
		}
		var req struct{ PackageDigest string }
		if decodeOrder(input, &req) != nil || req.PackageDigest != digestOfBytes(pkg) {
			t.Fatal("installer received extra inputs or wrong digest")
		}
		p.target = g.ID()
		p.actual = strings.TrimSpace(string(pkg))
		if p.fault == "restart loses B" {
			p.actual = "A,A"
		}
		return "PASS"
	}
	var req struct {
		TargetCubeID, Challenge string
		Manifest                map[string]string
		Checks                  []struct{ ID, Check, FixtureDigest string }
	}
	if err := decodeOrder(input, &req); err != nil {
		t.Fatal(err)
	}
	count := 1
	if p.fault == "omitted feedback" || p.fault == "one return" {
		count = 2
	}
	if p.fault == "two returns" || p.fault == "regression" {
		count = 3
	}
	extended := p.fault == "additional" || p.fault == "one return" || p.fault == "two returns" || p.fault == "regression"
	if extended {
		count++
	}
	if req.TargetCubeID != p.target || !slices.Contains(p.Live(), p.target) || p.target == g.ID() || req.Challenge == "" || len(req.Checks) != count || req.Checks[0].Check != "replay" || req.Checks[0].ID != "unique" {
		t.Fatalf("verifier inputs: %s", input)
	}
	proof := []byte("read keys: " + p.actual)
	write("proof-unique.bin", proof)
	fixture := []byte("replay-after-restart")
	write("fixture-unique.bin", fixture)
	obs := map[string]string{"ID": "unique", "Check": "replay", "Actual": p.actual, "Unit": "keys", "FixtureDigest": digestOfBytes(fixture), "PackageDigest": digestOfBytes(read("/workspace/package.bin")), "ProofDigest": digestOfBytes(proof)}
	rows := []map[string]string{obs}
	if extended {
		for _, check := range req.Checks[1:] {
			actual := p.actual
			if p.fault == "regression" && check.ID == "sites" {
				actual = "missing site"
			}
			proof := []byte(check.ID + " " + req.Challenge + " " + actual)
			write("proof-"+check.ID+".bin", proof)
			write("fixture-"+check.ID+".bin", fixture)
			rows = append(rows, map[string]string{"ID": check.ID, "Check": check.Check, "Actual": actual, "Unit": "keys", "FixtureDigest": digestOfBytes(fixture), "PackageDigest": obs["PackageDigest"], "ProofDigest": digestOfBytes(proof)})
		}
	}
	switch p.fault {
	case "verdict instead of measurement":
		obs["Status"] = "PASS"
	case "old target":
		req.TargetCubeID = "previous"
	case "old challenge":
		req.Challenge = "stale"
	case "repeated check":
		rows = append(rows, obs)
	case "wrong check":
		obs["Check"] = "other"
	case "wrong fixture":
		write("fixture-unique.bin", []byte("different"))
	case "wrong package":
		obs["PackageDigest"] = digestOf("other")
	case "incorrect unit":
		obs["Unit"] = "count"
	case "empty proof":
		write("proof-unique.bin", nil)
	case "substituted proof":
		write("proof-unique.bin", []byte("forged"))
	case "omitted test":
		rows = nil
	}
	report := string(orderJSON(map[string]any{"TargetCubeID": req.TargetCubeID, "Challenge": req.Challenge, "Observations": rows}))
	if p.fault == "duplicated field" {
		return strings.Replace(report, `"Actual":"A,B"`, `"Actual":"A,A","Actual":"A,B"`, 1)
	}
	return report
}

// ── V2 qualification fixtures ───────────────────────────────────────────────

const (
	v2QualifyBase     = "1111111111111111111111111111111111111111"
	v2QualifyTreeOne  = "2222222222222222222222222222222222222222"
	v2QualifyTreeTwo  = "3333333333333333333333333333333333333333"
	v2QualifyCombined = "4444444444444444444444444444444444444444"
)

type qualifyV2Faults struct {
	duplicate, omit, inconclusive        bool
	inconclusiveMeasured                 bool
	wrongTarget, wrongPackage            bool
	staleChallenge, swapProof, extra     bool
	installFails, missingSBOM            bool
	builderDigestMismatch                bool
	redactionsZero, sameDerivative       bool
	captureOmit, captureWrongTarget      bool
	captureWrongPackage, captureMismatch bool
	destroyFails, cleanupUnconfirmed     bool
	destroyFailsPhase                    string
	listFails, listFailsTarget           bool
	wrongTemplate                        bool
}

type qualifyV2Provider struct {
	*sandbox.Fake
	t          *testing.T
	pins       OrderV2QualifyPins
	checks     map[string]evidence.OrderV2Check
	fixtures   map[string][]byte
	base, tree string
	faults     qualifyV2Faults
	specs      []sandbox.Spec
	events     []string
	guests     map[string]*qualifyV2Guest
	serving    map[string]string
	phases     map[string]string
	target     string
	guard      *V2CreateGuard

	builderSaw      []string
	verifierSaw     []string
	captureSaw      []string
	targetSaw       []string
	builderExcluded bool
	builderGit      bool
}

type qualifyV2Guest struct {
	sandbox.Sandbox
	root     string
	template string
}

func (g *qualifyV2Guest) Template() string {
	if g.template != "" {
		return g.template
	}
	return g.Sandbox.Template()
}

func (g *qualifyV2Guest) ReadFile(_ context.Context, name string) ([]byte, error) {
	return os.ReadFile(filepath.Join(g.root, name))
}

func (g *qualifyV2Guest) WriteFile(_ context.Context, name string, data []byte) error {
	full := filepath.Join(g.root, name)
	if err := os.MkdirAll(filepath.Dir(full), 0700); err != nil {
		return err
	}
	return os.WriteFile(full, data, 0600)
}

func newQualifyV2Provider(t *testing.T, pins OrderV2QualifyPins, scope evidence.OrderV2Scope, fixtures map[string][]byte, base, tree string) *qualifyV2Provider {
	return &qualifyV2Provider{
		Fake: sandbox.NewFake(), t: t, pins: pins, checks: scope.Checks, fixtures: fixtures,
		base: base, tree: tree, guests: map[string]*qualifyV2Guest{}, serving: map[string]string{},
		phases: map[string]string{}, guard: NewV2CreateGuard(),
	}
}

func (p *qualifyV2Provider) CreateGuard() *V2CreateGuard { return p.guard }

func qualifyV2Out(value any) (sandbox.Execution, error) {
	if text, ok := value.(string); ok {
		return sandbox.Execution{Stdout: text}, nil
	}
	return sandbox.Execution{Stdout: string(orderJSON(value))}, nil
}

func qualifyV2Walk(t *testing.T, root string) []string {
	t.Helper()
	var names []string
	err := filepath.WalkDir(root, func(name string, entry os.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		rel, relErr := filepath.Rel(root, name)
		if relErr != nil {
			return relErr
		}
		names = append(names, filepath.ToSlash(rel))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(names)
	return names
}

func (p *qualifyV2Provider) Create(ctx context.Context, spec sandbox.Spec) (sandbox.Sandbox, error) {
	if p.guard != nil {
		if err := p.guard.Check(ctx, spec); err != nil {
			return nil, err
		}
	}
	sb, err := p.Fake.Create(ctx, spec)
	if err != nil {
		return nil, err
	}
	phase := strings.TrimPrefix(spec.Metadata["purpose"], "qualification-")
	guest := &qualifyV2Guest{Sandbox: sb, root: p.t.TempDir()}
	if p.faults.wrongTemplate && phase == "target" {
		guest.template = p.pins.Template + "-wrong"
	}
	if p.faults.listFailsTarget && phase == "target" {
		p.faults.listFails = true
	}
	if err := os.MkdirAll(filepath.Join(guest.root, "workspace"), 0700); err != nil {
		p.t.Fatal(err)
	}
	p.guests[sb.ID()] = guest
	p.phases[sb.ID()] = phase
	p.specs = append(p.specs, spec)
	p.events = append(p.events, "create:"+phase+":"+sb.ID())
	p.Fake.ExecuteFunc = func(cmd sandbox.Command) (sandbox.Execution, error) {
		return p.execute(ctx, guest, phase, cmd)
	}
	return guest, nil
}

func (p *qualifyV2Provider) Destroy(ctx context.Context, id string) error {
	switch {
	case p.faults.cleanupUnconfirmed:
		return nil
	case p.faults.destroyFails && id == p.target:
		return fmt.Errorf("fake: refused to destroy target %s", id)
	case p.faults.destroyFailsPhase != "" && p.phases[id] == p.faults.destroyFailsPhase:
		return fmt.Errorf("fake: refused to destroy %s guest %s", p.phases[id], id)
	}
	if err := p.Fake.Destroy(ctx, id); err != nil {
		return err
	}
	p.events = append(p.events, "destroy:"+id)
	return nil
}

func (p *qualifyV2Provider) List(ctx context.Context) ([]sandbox.Info, error) {
	if p.faults.listFails {
		return nil, errors.New("fake: inventory list failed")
	}
	return p.Fake.List(ctx)
}

func (p *qualifyV2Provider) programs() []OrderProgram {
	return []OrderProgram{p.pins.Builder, p.pins.Installer, p.pins.Verifier, p.pins.Observer, p.pins.Sanitizer}
}

func (p *qualifyV2Provider) expectPhase(got, want, program string) {
	if got != want {
		p.t.Errorf("program %s ran in a %s guest, want %s", program, got, want)
	}
}

func (p *qualifyV2Provider) execute(ctx context.Context, guest *qualifyV2Guest, phase string, cmd sandbox.Command) (sandbox.Execution, error) {
	switch cmd.Argv[0] {
	case "sha256sum":
		target := cmd.Argv[len(cmd.Argv)-1]
		for _, program := range p.programs() {
			if program.Path == target {
				return qualifyV2Out(strings.TrimPrefix(program.Digest, "sha256:") + "  " + program.Path)
			}
		}
		return sandbox.Execution{ExitCode: 1}, fmt.Errorf("fake: unexpected digest target %q", target)
	case p.pins.Builder.Path:
		p.expectPhase(phase, "builder", cmd.Argv[0])
		return p.builder(ctx, guest, cmd)
	case p.pins.Installer.Path:
		p.expectPhase(phase, "target", cmd.Argv[0])
		return p.installer(ctx, guest, cmd)
	case p.pins.Verifier.Path:
		p.expectPhase(phase, "verifier", cmd.Argv[0])
		return p.verifier(ctx, guest, cmd)
	case p.pins.Observer.Path:
		p.expectPhase(phase, "capture", cmd.Argv[0])
		return p.observer(ctx, guest, cmd)
	case p.pins.Sanitizer.Path:
		p.expectPhase(phase, "capture", cmd.Argv[0])
		return p.sanitizer(ctx, guest, cmd)
	}
	args := slices.Clone(cmd.Argv)
	workspace := filepath.Join(guest.root, "workspace")
	for index, arg := range args {
		args[index] = strings.ReplaceAll(arg, "/workspace", workspace)
	}
	command := ordertest.LocalCommand(ctx, args)
	command.Dir = workspace
	data, err := command.Output()
	if err != nil {
		return sandbox.Execution{ExitCode: 1}, err
	}
	return qualifyV2Out(string(data))
}

func (p *qualifyV2Provider) readInput(guest *qualifyV2Guest, cmd sandbox.Command) []byte {
	input, err := guest.ReadFile(context.Background(), cmd.StdinPath)
	if err != nil {
		p.t.Fatalf("cannot read program input: %v", err)
	}
	return input
}

func (p *qualifyV2Provider) builder(ctx context.Context, guest *qualifyV2Guest, cmd sandbox.Command) (sandbox.Execution, error) {
	var request orderV2QualifBuildInput
	if err := json.Unmarshal(p.readInput(guest, cmd), &request); err != nil {
		p.t.Fatalf("builder input: %v", err)
	}
	repository, ok := request.Repositories["api"]
	if !ok || repository.Dir != "/workspace/repo-api" || repository.Base != p.base || repository.Tree != p.tree {
		p.t.Fatalf("builder received the wrong projection binding: %+v", request)
	}
	dir := filepath.Join(guest.root, "workspace", "repo-api")
	p.builderSaw = qualifyV2Walk(p.t, dir)
	if _, err := os.Stat(filepath.Join(dir, ".git")); err == nil {
		p.builderGit = true
	}
	if _, err := os.Stat(filepath.Join(dir, "PRIVATE.txt")); err == nil {
		p.builderExcluded = true
	}
	var packageBytes bytes.Buffer
	for _, name := range p.builderSaw {
		data, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(name)))
		if err != nil {
			p.t.Fatal(err)
		}
		fmt.Fprintf(&packageBytes, "%s:%s\n", name, data)
	}
	pkg := packageBytes.Bytes()
	_ = guest.WriteFile(ctx, "/workspace/package.bin", pkg)
	if p.faults.builderDigestMismatch {
		_ = guest.WriteFile(ctx, "/workspace/package.bin", []byte("tampered package"))
	}
	for _, name := range orderV2QualifBuilderDocuments {
		if p.faults.missingSBOM && name == "sbom.json" {
			continue
		}
		document := []byte(fmt.Sprintf(`{"doc":%q}`, name))
		if strings.HasSuffix(name, ".md") {
			document = []byte(name + "\n")
		}
		if err := guest.WriteFile(ctx, "/workspace/"+name, document); err != nil {
			p.t.Fatal(err)
		}
	}
	return qualifyV2Out(map[string]string{"PackageDigest": digestOfBytes(pkg)})
}

func (p *qualifyV2Provider) installer(ctx context.Context, guest *qualifyV2Guest, cmd sandbox.Command) (sandbox.Execution, error) {
	var request orderPackage
	if err := json.Unmarshal(p.readInput(guest, cmd), &request); err != nil {
		p.t.Fatalf("installer input: %v", err)
	}
	workspace := filepath.Join(guest.root, "workspace")
	entries, err := os.ReadDir(workspace)
	if err != nil {
		p.t.Fatalf("target workspace is unreadable: %v", err)
	}
	allowed := map[string]bool{".esf-input.json": true, "package.bin": true, "environment.json": true}
	for _, entry := range entries {
		if !allowed[entry.Name()] {
			p.t.Fatalf("target must receive only the package, installer input and pinned environment manifest, got %v", entries)
		}
	}
	p.targetSaw = nil
	for _, entry := range entries {
		p.targetSaw = append(p.targetSaw, entry.Name())
	}
	slices.Sort(p.targetSaw)
	pkg, err := os.ReadFile(filepath.Join(workspace, "package.bin"))
	if err != nil || digestOfBytes(pkg) != request.PackageDigest {
		p.t.Fatalf("installer received the wrong package")
	}
	if p.faults.installFails {
		return sandbox.Execution{ExitCode: 1}, nil
	}
	p.target = guest.ID()
	p.serving[guest.ID()] = request.PackageDigest
	return qualifyV2Out("PASS")
}

func (p *qualifyV2Provider) verifier(ctx context.Context, guest *qualifyV2Guest, cmd sandbox.Command) (sandbox.Execution, error) {
	var request orderV2QualifProbeInput
	if err := json.Unmarshal(p.readInput(guest, cmd), &request); err != nil {
		p.t.Fatalf("verifier input: %v", err)
	}
	if request.TargetCubeID != p.target || p.serving[request.TargetCubeID] != request.Manifest["package.bin"] {
		p.t.Fatalf("verifier did not receive the running target and package")
	}
	p.verifierSaw = qualifyV2Walk(p.t, filepath.Join(guest.root, "workspace"))
	var observations []orderV2QualifObservation
	for _, probe := range request.Checks {
		check := p.checks[probe.Check]
		fixture := p.fixtures[probe.Check]
		actual := check.Expected
		if p.faults.duplicate && probe.Check == "replay" {
			actual = "A,A"
		}
		if !p.faults.omit {
			proof := []byte("raw:" + request.Challenge + ":" + probe.ID + ":" + actual)
			_ = guest.WriteFile(ctx, "/workspace/"+evidence.OrderV2FixtureName(probe.ID), fixture)
			if p.faults.swapProof {
				_ = guest.WriteFile(ctx, "/workspace/"+evidence.OrderV2ProofName(probe.ID), []byte("forged"))
			} else {
				_ = guest.WriteFile(ctx, "/workspace/"+evidence.OrderV2ProofName(probe.ID), proof)
			}
			row := orderV2QualifObservation{
				ID: probe.ID, Check: probe.Check, Actual: actual, Unit: check.Unit,
				PackageDigest: request.Manifest["package.bin"], FixtureDigest: probe.FixtureDigest,
				ProofDigest: digestOfBytes(proof),
			}
			if p.faults.inconclusive {
				row = orderV2QualifObservation{ID: probe.ID, Check: probe.Check, Status: evidence.OrderV2StatusInconclusive}
			}
			if p.faults.inconclusiveMeasured {
				row.Status = evidence.OrderV2StatusInconclusive
			}
			if p.faults.wrongPackage {
				row.PackageDigest = digestOfBytes([]byte("older package"))
			}
			observations = append(observations, row)
		}
	}
	if p.faults.extra {
		observations = append(observations, orderV2QualifObservation{
			ID: "ghost", Check: "replay", Actual: "A,B", Unit: "keys",
			PackageDigest: request.Manifest["package.bin"], FixtureDigest: digestOfBytes([]byte("x")),
			ProofDigest: digestOfBytes([]byte("y")),
		})
	}
	report := orderV2QualifProbeReport{TargetCubeID: request.TargetCubeID, Challenge: request.Challenge, Observations: observations}
	if p.faults.wrongTarget {
		report.TargetCubeID = "old-target"
	}
	if p.faults.staleChallenge {
		report.Challenge = "stale"
	}
	return qualifyV2Out(report)
}

func (p *qualifyV2Provider) observer(ctx context.Context, guest *qualifyV2Guest, cmd sandbox.Command) (sandbox.Execution, error) {
	var request orderV2QualifCaptureInput
	if err := json.Unmarshal(p.readInput(guest, cmd), &request); err != nil {
		p.t.Fatalf("observer input: %v", err)
	}
	if request.TargetCubeID != p.target || p.serving[request.TargetCubeID] != request.Manifest["package.bin"] {
		p.t.Fatalf("observer did not receive the running target and package")
	}
	p.captureSaw = qualifyV2Walk(p.t, filepath.Join(guest.root, "workspace"))
	var captures []orderV2QualifCapture
	for _, probe := range request.Checks {
		check := p.checks[probe.Check]
		actual := check.Expected
		if p.faults.captureMismatch {
			actual = "hidden"
		}
		if p.faults.captureOmit {
			continue
		}
		raw := []byte("capture:" + request.Challenge + ":" + probe.ID + ":" + actual)
		_ = guest.WriteFile(ctx, "/workspace/"+evidence.OrderV2FixtureName(probe.ID), p.fixtures[probe.Check])
		_ = guest.WriteFile(ctx, "/workspace/raw-"+probe.ID+".bin", raw)
		captures = append(captures, orderV2QualifCapture{
			ID: probe.ID, Check: probe.Check, FixtureDigest: probe.FixtureDigest,
			RawFile: "raw-" + probe.ID + ".bin", RawDigest: digestOfBytes(raw), Actual: actual,
			Unit: check.Unit, PackageDigest: request.Manifest["package.bin"],
		})
	}
	if p.faults.captureWrongPackage {
		for index := range captures {
			captures[index].PackageDigest = digestOfBytes([]byte("older package"))
		}
	}
	report := orderV2QualifCaptureReport{TargetCubeID: request.TargetCubeID, Challenge: request.Challenge, Captures: captures}
	if p.faults.captureWrongTarget {
		report.TargetCubeID = "old-target"
	}
	return qualifyV2Out(report)
}

func (p *qualifyV2Provider) sanitizer(ctx context.Context, guest *qualifyV2Guest, cmd sandbox.Command) (sandbox.Execution, error) {
	var request orderV2QualifSanitizeInput
	if err := json.Unmarshal(p.readInput(guest, cmd), &request); err != nil {
		p.t.Fatalf("sanitizer input: %v", err)
	}
	raw, err := guest.ReadFile(ctx, "/workspace/"+request.RawFile)
	if err != nil || digestOfBytes(raw) != request.RawDigest {
		p.t.Fatalf("sanitizer received an unbound raw proof")
	}
	derivative := []byte("sanitized:" + string(raw))
	if p.faults.sameDerivative {
		derivative = raw
	}
	if err := guest.WriteFile(ctx, "/workspace/"+request.Derivative, derivative); err != nil {
		p.t.Fatal(err)
	}
	redactions := 1
	if p.faults.redactionsZero {
		redactions = 0
	}
	return qualifyV2Out(orderV2QualifSanitizeReport{Derivative: request.Derivative, SanitizedDigest: digestOfBytes(derivative), Redactions: redactions})
}

// ── V2 qualification tests ──────────────────────────────────────────────────

type qualifyV2Fixture struct {
	desk  *V2Desk
	input OrderV2QualifyInput
	fake  *qualifyV2Provider
}

func qualifyV2RiskPolicy(allowCode bool) RiskPolicy {
	policy := RiskPolicy{
		Ceiling:   string(RiskTierHumanApproval),
		AutoMerge: []string{string(RiskTierLow)},
		WorkTypes: map[string]WorkTypeRisk{"feature": {Tier: string(RiskTierLow)}},
	}
	if allowCode {
		policy.TestAllowlist = []string{"src/store", "src/export"}
	} else {
		policy.DocsAllowlist = []string{"docs/"}
	}
	return policy
}

func newQualifyV2Fixture(t *testing.T) *qualifyV2Fixture {
	t.Helper()
	desk, _ := v2TestDesk(t)
	observer := startV2PlanMeterObserver(t, 5)
	desk.policy.Runtime = observer.runtime
	desk.cfg.Policies = map[string]RiskPolicy{"v2-test": qualifyV2RiskPolicy(true)}
	desk.policy.RiskPolicy = "v2-test"
	desk.policy.WorkType = "feature"
	desk.policy.Environment = "staging"
	desk.policy.Options = map[string]string{v2BudgetPolicyOption: string(orderJSON(v2Policy(func(p *V2BudgetPolicy) {
		p.CeilingMicros, p.OrderCeilingMicros = 1_000_000_000, 1_000_000_000
		p.Phases = map[string]int64{
			V2PhasePlanning: 1_000_000_000, V2PhaseAttempt: 1_000_000_000, V2PhaseVerification: 1_000_000_000,
			V2PhaseRepair: 1_000_000_000, V2PhaseTrial: 1_000_000_000,
		}
		p.MaxTrials = 0
	})))}

	pins := OrderV2QualifyPins{
		Template:       "v2-qualify-template",
		TimeoutSeconds: 30,
		AllowOut:       []string{"observer.approved.test"},
		Builder:        OrderProgram{"/opt/esf-v2-builder", digestOfBytes([]byte("v2-builder"))},
		Installer:      OrderProgram{"/opt/esf-v2-installer", digestOfBytes([]byte("v2-installer"))},
		Verifier:       OrderProgram{"/opt/esf-v2-verifier", digestOfBytes([]byte("v2-verifier"))},
		Observer:       OrderProgram{"/opt/esf-v2-observer", digestOfBytes([]byte("v2-observer"))},
		Sanitizer:      OrderProgram{"/opt/esf-v2-sanitizer", digestOfBytes([]byte("v2-sanitizer"))},
	}
	fixtureReplay := []byte("v2 fixture replay bytes")
	fixturePage := []byte("v2 fixture page bytes")
	patchStore := []byte("diff --git a/src/store/replay.go b/src/store/replay.go\n--- a/src/store/replay.go\n+++ b/src/store/replay.go\n@@ -1 +1 @@\n-old\n+new\n")
	patchExport := []byte("diff --git a/src/export/client.go b/src/export/client.go\n--- a/src/export/client.go\n+++ b/src/export/client.go\n@@ -1 +1 @@\n-old\n+new\n")
	combined := bytes.Join([][]byte{patchStore, patchExport}, nil)
	projection := []OrderV2ProjectedFile{
		{Path: "README.md", Data: []byte("# api\n")},
		{Path: "src/export/client.go", Data: []byte("package export\n")},
		{Path: "src/store/replay.go", Data: []byte("package store\n")},
	}
	for index := range projection {
		projection[index].Digest = digestOfBytes(projection[index].Data)
	}
	created, _, err := desk.Create(v2CreateEvent(t, "create", "requester", "proj", fmt.Sprintf("req-qualify-%d", time.Now().UnixNano())))
	if err != nil {
		t.Fatalf("create qualification order: %v", err)
	}
	approved, err := NewV2Event("approve", "owner", "proj", desk.Now(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = approved.WithEventID(fmt.Sprintf("approve-qualify-%d", time.Now().UnixNano())); err != nil {
		t.Fatal(err)
	}
	if _, err = desk.Update(created.ID, approved, func(order *V2Order) (string, error) {
		return "approved", order.Transition(V2StageApproved, "qualification authorized", approved)
	}); err != nil {
		t.Fatalf("approve qualification order: %v", err)
	}
	trialDocument := []byte("Open the export and read the quoted rows\n")
	scope := evidence.OrderV2Scope{
		OrderID: created.ID, Revision: 2, Generation: 1,
		PolicyDigest: digestOfBytes([]byte("v2-policy")), ContextDigest: digestOfBytes([]byte("v2-context")),
		Repositories: map[string]evidence.OrderV2Repository{"api": {Base: v2QualifyBase}},
		Tasks: []evidence.OrderV2Task{
			{ID: "storage", Repository: "api", Owner: "ana", ReadPaths: []string{"src/store"}, WritePaths: []string{"src/store"}, Interfaces: map[string]string{"store": "v1"}},
			{ID: "export", Repository: "api", Owner: "bo", ReadPaths: []string{"src/export"}, WritePaths: []string{"src/export"}, Interfaces: map[string]string{"export": "v1"}, DependsOn: []string{"storage"}},
		},
		Checks: map[string]evidence.OrderV2Check{
			"replay": {Family: evidence.OrderV2FamilyProgrammatic, Expected: "A,B", Unit: "keys", FixtureDigest: digestOfBytes(fixtureReplay), ToolDigest: pins.Verifier.Digest, Mandatory: true},
			"page":   {Family: evidence.OrderV2FamilyVisible, Expected: "shown", Unit: "page", FixtureDigest: digestOfBytes(fixturePage), ToolDigest: pins.Verifier.Digest, Mandatory: true},
			"review": {Family: evidence.OrderV2FamilyManual, Expected: "found", Unit: "section", Mandatory: true, ManualRole: "reviewer", Rubric: "check quoting and row order"},
		},
		Obligations: []evidence.OrderV2Obligation{
			{ID: "replay", Check: "replay", Task: "storage"},
			{ID: "page", Check: "page", Task: "export"},
			{ID: "review", Check: "review", Task: "storage", Manual: true},
		},
		Programs: evidence.OrderV2Programs{
			Builder: pins.Builder.Digest, Installer: pins.Installer.Digest, Verifier: pins.Verifier.Digest,
			Observer: pins.Observer.Digest, Sanitizer: pins.Sanitizer.Digest,
		},
		Limits:                  evidence.OrderV2Limits{AttachmentBytes: 16 << 20, AttachmentFiles: 64, SpendMicros: 1_000_000, RepairAttempts: 2, TrialMinutes: 30},
		Phases:                  []string{evidence.OrderV2PhaseBuilder, evidence.OrderV2PhaseTarget, evidence.OrderV2PhaseVerifier, evidence.OrderV2PhaseCapture},
		Files:                   []string{"package.bin", "sbom.json", "provenance.json", "reproduction.json", "runbook.md", "rollback.md", evidence.OrderV2TrialInstructionsFile},
		Trials:                  []evidence.OrderV2TrialAssignment{{ID: "trial-ana", Reviewer: "ana", Role: "reviewer"}},
		TrialInstructionsDigest: digestOfBytes(trialDocument),
	}
	attempts := []OrderV2AttemptCapture{
		{
			Attempt: evidence.OrderV2Attempt{ID: "storage", Task: "storage", InputTree: v2QualifyBase, OutputTree: v2QualifyTreeOne, PatchDigest: digestOfBytes(patchStore), Paths: []string{"src/store/replay.go"}},
			Patch:   patchStore,
		},
		{
			Attempt: evidence.OrderV2Attempt{ID: "export", Task: "export", InputTree: v2QualifyTreeOne, OutputTree: v2QualifyCombined, PatchDigest: digestOfBytes(patchExport), Paths: []string{"src/export/client.go"}},
			Patch:   patchExport,
		},
	}
	repositories := map[string]OrderV2AssembledRepository{
		"api": {Base: v2QualifyBase, Tree: v2QualifyCombined, Patch: combined, Files: projection},
	}
	input := OrderV2QualifyInput{
		OrderID: created.ID, Revision: scope.Revision, Generation: 1,
		Scope: scope, Repositories: repositories, Attempts: attempts,
		TrialInstructions: trialDocument, Pins: pins,
		Authorization: OrderV2QualifyAuthorization{MaxRisk: RiskTierLow, Votes: 0, RepairAttempts: 0},
	}
	fixture := &qualifyV2Fixture{desk: desk, input: input}
	fixture.fake = newQualifyV2Provider(t, pins, scope, map[string][]byte{"replay": fixtureReplay, "page": fixturePage}, v2QualifyBase, v2QualifyCombined)
	t.Cleanup(func() {
		for _, id := range fixture.fake.Fake.Live() {
			_ = fixture.fake.Fake.Destroy(context.Background(), id)
		}
	})
	return fixture
}

func (f *qualifyV2Fixture) run(t *testing.T) (OrderV2Qualification, error) {
	t.Helper()
	return f.desk.QualifyOrderV2(t.Context(), f.fake, f.input)
}

func (f *qualifyV2Fixture) setRiskPolicy(t *testing.T, allowCode bool) {
	t.Helper()
	f.desk.cfg.Policies["v2-test"] = qualifyV2RiskPolicy(allowCode)
}

func qualifyV2ResultByID(t *testing.T, qualification OrderV2Qualification, id string) evidence.OrderV2Result {
	t.Helper()
	for _, result := range qualification.Candidate.Results {
		if result.ID == id {
			return result
		}
	}
	t.Fatalf("missing qualification result %q", id)
	return evidence.OrderV2Result{}
}

func qualifyV2VerifyOffline(t *testing.T, desk *V2Desk, bundle evidence.OrderV2Bundle) evidence.OrderV2Verdict {
	t.Helper()
	verdict, err := evidence.VerifyOrderV2(bundle, evidence.OrderV2VerifyOptions{PublicKeys: []ed25519.PublicKey{desk.journal.pub}})
	if err != nil {
		t.Fatalf("sealed V2 bundle did not verify offline: %v", err)
	}
	return verdict
}

func qualifyV2CloneBundle(bundle evidence.OrderV2Bundle) evidence.OrderV2Bundle {
	cloned := bundle
	cloned.Attachments = map[string][]byte{}
	for name, data := range bundle.Attachments {
		cloned.Attachments[name] = slices.Clone(data)
	}
	cloned.Trials = slices.Clone(bundle.Trials)
	cloned.History = slices.Clone(bundle.History)
	cloned.Candidate.Payload = slices.Clone(bundle.Candidate.Payload)
	cloned.Scope.Payload = slices.Clone(bundle.Scope.Payload)
	return cloned
}

func TestV2QualificationSealsReadyBundle(t *testing.T) {
	f := newQualifyV2Fixture(t)
	result, err := f.run(t)
	if err != nil {
		t.Fatal(err)
	}
	if !result.Decision.Ready || result.Decision.Hold != "" || !result.Decision.ProductVerified || result.Decision.ReworkEligible {
		t.Fatalf("unexpected decision: %+v", result.Decision)
	}
	if !result.Verdict.Trusted || !result.Verdict.Integrity || !result.Verdict.Complete || !result.Verdict.MachineReady {
		t.Fatalf("unexpected verdict: %+v", result.Verdict)
	}
	if result.Decision.Risk.Tier != RiskTierLow {
		t.Fatalf("unexpected path risk: %+v", result.Decision.Risk)
	}
	expectedFiles := []string{
		"package.bin", "sbom.json", "provenance.json", "reproduction.json", "runbook.md", "rollback.md",
		evidence.OrderV2TrialInstructionsFile, evidence.OrderV2SourcePatchName("api"),
		evidence.OrderV2AttemptPatchName("storage"), evidence.OrderV2AttemptPatchName("export"),
		evidence.OrderV2ProofName("replay"), evidence.OrderV2FixtureName("replay"),
		evidence.OrderV2FixtureName("page"), evidence.OrderV2MediaName("page", "png"),
	}
	slices.Sort(expectedFiles)
	var gotFiles []string
	for name := range result.Bundle.Attachments {
		gotFiles = append(gotFiles, name)
	}
	slices.Sort(gotFiles)
	if !slices.Equal(gotFiles, expectedFiles) {
		t.Fatalf("unexpected exported attachment set: %v", gotFiles)
	}
	if _, ok := result.Bundle.Attachments["raw-page.bin"]; ok {
		t.Fatal("private raw capture crossed into the export")
	}
	if len(result.Candidate.Media) != 1 {
		t.Fatalf("expected one media binding: %+v", result.Candidate.Media)
	}
	media := result.Candidate.Media[0]
	if media.Criterion != "page" || media.Result != "page" || media.Derivative != evidence.OrderV2MediaName("page", "png") ||
		media.Redactions < 1 || media.SanitizerDigest != f.input.Scope.Programs.Sanitizer ||
		media.PackageDigest != result.Candidate.PackageDigest || media.FixtureDigest != f.input.Scope.Checks["page"].FixtureDigest {
		t.Fatalf("unbounded media binding: %+v", media)
	}
	rawMedia, err := f.desk.Blob(result.Ref.ProofManifest["page"])
	if err != nil || !bytes.HasPrefix(rawMedia, []byte("capture:")) {
		t.Fatalf("missing private raw capture: %v %q", err, rawMedia)
	}
	if derivative := result.Bundle.Attachments[evidence.OrderV2MediaName("page", "png")]; !bytes.HasPrefix(derivative, []byte("sanitized:")) {
		t.Fatalf("unexpected sanitized derivative %q", derivative)
	}
	if result.Candidate.Manifest[evidence.OrderV2MediaName("page", "png")] != media.SanitizedDigest {
		t.Fatal("media derivative digest is not bound to the manifest")
	}
	if len(result.Candidate.Attempts) != 2 || result.Candidate.Repositories["api"].PatchDigest != digestOfBytes(f.input.Repositories["api"].Patch) {
		t.Fatalf("unexpected assembled candidate: %+v", result.Candidate)
	}
	if result.Candidate.TrialInstructions != digestOfBytes(f.input.TrialInstructions) {
		t.Fatal("trial instructions are not bound to the candidate")
	}
	if len(result.Candidate.Phases) != len(f.input.Scope.Phases) {
		t.Fatalf("candidate does not reserve every required phase: %+v", result.Candidate.Phases)
	}
	cubes := map[string]bool{}
	for phase, receipt := range result.Candidate.Phases {
		if cubes[receipt.CubeID] || receipt.Phase != phase || !receipt.Cleanup || !receipt.Fresh ||
			receipt.Challenge != result.Candidate.Challenge || receipt.Outcome != evidence.OrderV2PhasePass {
			t.Fatalf("invalid phase receipt %q: %+v", phase, receipt)
		}
		cubes[receipt.CubeID] = true
	}
	if result.Candidate.Phases[evidence.OrderV2PhaseTarget].InputDigest != result.Candidate.PackageDigest ||
		result.Candidate.Phases[evidence.OrderV2PhaseVerifier].InputDigest != result.Candidate.PackageDigest ||
		result.Candidate.Phases[evidence.OrderV2PhaseCapture].InputDigest != result.Candidate.PackageDigest ||
		result.Candidate.Phases[evidence.OrderV2PhaseBuilder].InputDigest == "" {
		t.Fatal("phase receipts do not bind their package or build input")
	}
	builderPhase := result.Candidate.Phases[evidence.OrderV2PhaseBuilder]
	targetPhase := result.Candidate.Phases[evidence.OrderV2PhaseTarget]
	verifierPhase := result.Candidate.Phases[evidence.OrderV2PhaseVerifier]
	capturePhase := result.Candidate.Phases[evidence.OrderV2PhaseCapture]
	if targetPhase.StartedAt.Before(builderPhase.EndedAt) || verifierPhase.StartedAt.Before(targetPhase.EndedAt) ||
		capturePhase.StartedAt.Before(verifierPhase.EndedAt) {
		t.Fatal("phase receipts are not ordered")
	}
	verdict := qualifyV2VerifyOffline(t, f.desk, result.Bundle)
	if !verdict.MachineReady || !verdict.Complete {
		t.Fatalf("independent verification disagrees: %+v", verdict)
	}
	recordBytes, err := f.desk.Blob(result.Ref.Record)
	if err != nil {
		t.Fatal(err)
	}
	var record orderV2QualifRecord
	if err := json.Unmarshal(recordBytes, &record); err != nil || record.Schema != orderV2QualifSchema || !record.Decision.Ready {
		t.Fatalf("invalid qualification record: %v %+v", err, record)
	}
	sealedBytes, err := f.desk.Blob(result.Ref.CandidateBlob)
	if err != nil {
		t.Fatal(err)
	}
	var sealed evidence.OrderSeal
	var candidate evidence.OrderV2Candidate
	if err := json.Unmarshal(sealedBytes, &sealed); err != nil {
		t.Fatal(err)
	}
	if err := evidence.VerifyOrderSeal(sealed, evidence.OrderKindCandidateV2, []ed25519.PublicKey{f.desk.journal.pub}, &candidate); err != nil {
		t.Fatalf("stored candidate seal does not verify: %v", err)
	}
	if result.Ref.CandidateDigest != result.Bundle.Candidate.Digest || result.Ref.ScopeDigest != result.Bundle.Scope.Digest {
		t.Fatal("candidate reference does not name the sealed bundle")
	}
	if len(f.fake.Live()) != 0 {
		t.Fatalf("qualification leaked guests: %v", f.fake.Live())
	}
	if len(f.fake.specs) == 0 {
		t.Fatal("qualification created no guest")
	} else {
		var purposes []string
		for _, spec := range f.fake.specs {
			purposes = append(purposes, strings.TrimPrefix(spec.Metadata["purpose"], "qualification-"))
			if spec.Network.AllowInternet == nil || *spec.Network.AllowInternet {
				t.Fatal("qualification guest allowed public internet")
			}
			if !slices.Equal(spec.Network.AllowOut, f.input.Pins.AllowOut) {
				t.Fatalf("qualification guest has the wrong allowlist: %v", spec.Network.AllowOut)
			}
		}
		if !slices.Equal(purposes, []string{"builder", "target", "verifier", "capture"}) {
			t.Fatalf("unexpected guest order: %v", purposes)
		}
	}
	firstDestroy, targetCreate := -1, -1
	for index, event := range f.fake.events {
		if strings.HasPrefix(event, "destroy:") && firstDestroy < 0 {
			firstDestroy = index
		}
		if strings.HasPrefix(event, "create:target:") && targetCreate < 0 {
			targetCreate = index
		}
	}
	if firstDestroy < 0 || targetCreate < 0 || firstDestroy > targetCreate {
		t.Fatalf("builder was not destroyed before the target started: %v", f.fake.events)
	}
}

func TestV2QualificationAE6DuplicateIdentityFails(t *testing.T) {
	f := newQualifyV2Fixture(t)
	f.fake.faults.duplicate = true
	result, err := f.run(t)
	if err != nil {
		t.Fatal(err)
	}
	replay := qualifyV2ResultByID(t, result, "replay")
	if replay.Status != evidence.OrderV2StatusFail || replay.Actual != "A,A" {
		t.Fatalf("duplicate event did not fail identity: %+v", replay)
	}
	if strings.Count(f.input.Scope.Checks["replay"].Expected, ",") != strings.Count(replay.Actual, ",") {
		t.Fatal("AE6 fixture must preserve the total count")
	}
	if result.Verdict.Complete != true || result.Verdict.MachineReady || !result.Verdict.Integrity {
		t.Fatalf("failed identity must verify as complete but not ready: %+v", result.Verdict)
	}
	if result.Decision.Ready || !result.Decision.ReworkEligible || result.Decision.ProductVerified || result.Decision.NeedsAuthorization {
		t.Fatalf("in-scope failure was not routed to repair: %+v", result.Decision)
	}
	if !strings.Contains(result.Decision.Hold, "repair") {
		t.Fatalf("missing repair hold: %q", result.Decision.Hold)
	}

	// A replacement is a fresh qualification; only the corrected measurement
	// changes. AE6 says verify the full replacement from scratch.
	f.fake.faults.duplicate = false
	f.input.Generation = 2
	fixed, err := f.run(t)
	if err != nil {
		t.Fatal(err)
	}
	if !fixed.Decision.Ready || fixed.Candidate.Challenge == result.Candidate.Challenge {
		t.Fatalf("corrected replacement was not requalified: %+v", fixed.Decision)
	}
	if len(f.fake.specs) != 8 {
		t.Fatalf("replacement did not run every phase from scratch: %d guests", len(f.fake.specs))
	}
}

func TestV2QualificationOmittedCheckBlocksReadiness(t *testing.T) {
	f := newQualifyV2Fixture(t)
	f.fake.faults.omit = true
	result, err := f.run(t)
	if err != nil {
		t.Fatal(err)
	}
	if replay := qualifyV2ResultByID(t, result, "replay"); replay.Status != evidence.OrderV2StatusMissing || replay.Actual != "" {
		t.Fatalf("omitted check was not recorded as missing: %+v", replay)
	}
	if result.Verdict.Complete || result.Verdict.MachineReady || !result.Verdict.Trusted || !result.Verdict.Integrity {
		t.Fatalf("missing evidence must verify as incomplete: %+v", result.Verdict)
	}
	if result.Decision.Ready || result.Decision.ReworkEligible || !strings.Contains(result.Decision.Hold, "missing") {
		t.Fatalf("missing evidence did not block readiness: %+v", result.Decision)
	}
	if _, err := f.desk.Blob(result.Ref.ProofManifest["replay"]); err == nil {
		t.Fatal("a missing observation must not carry a raw proof")
	}
}

func TestV2QualificationInconclusiveBlocksReadiness(t *testing.T) {
	t.Run("undecidable observation", func(t *testing.T) {
		f := newQualifyV2Fixture(t)
		f.fake.faults.inconclusive = true
		result, err := f.run(t)
		if err != nil {
			t.Fatal(err)
		}
		replay := qualifyV2ResultByID(t, result, "replay")
		if replay.Status != evidence.OrderV2StatusInconclusive || replay.RawProofDigest != "" || replay.Proof != "" {
			t.Fatalf("inconclusive measurement carried partial evidence: %+v", replay)
		}
		if !result.Verdict.Complete || result.Verdict.MachineReady || !result.Verdict.Integrity {
			t.Fatalf("inconclusive evidence must verify as complete but not ready: %+v", result.Verdict)
		}
		if result.Decision.Ready || result.Decision.ReworkEligible || !strings.Contains(result.Decision.Hold, "inconclusive") {
			t.Fatalf("inconclusive evidence did not block readiness: %+v", result.Decision)
		}
	})
	t.Run("measured but undecided", func(t *testing.T) {
		f := newQualifyV2Fixture(t)
		f.fake.faults.inconclusiveMeasured = true
		result, err := f.run(t)
		if err != nil {
			t.Fatal(err)
		}
		replay := qualifyV2ResultByID(t, result, "replay")
		if replay.Status != evidence.OrderV2StatusInconclusive || replay.RawProofDigest == "" || replay.Proof == "" {
			t.Fatalf("measured inconclusive evidence is unbound: %+v", replay)
		}
		if _, ok := result.Bundle.Attachments[evidence.OrderV2ProofName("replay")]; !ok {
			t.Fatal("measured inconclusive evidence must retain its raw proof")
		}
		if !result.Verdict.Complete || result.Verdict.MachineReady {
			t.Fatalf("measured inconclusive evidence must not be ready: %+v", result.Verdict)
		}
		if result.Decision.Ready || result.Decision.ReworkEligible || !strings.Contains(result.Decision.Hold, "inconclusive") {
			t.Fatalf("measured inconclusive evidence did not block readiness: %+v", result.Decision)
		}
	})
}

func TestV2QualificationChangedToolRefused(t *testing.T) {
	t.Run("changed verifier pin", func(t *testing.T) {
		f := newQualifyV2Fixture(t)
		f.input.Pins.Verifier = OrderProgram{"/opt/esf-v2-verifier", digestOfBytes([]byte("upgraded verifier"))}
		if _, err := f.run(t); !errors.Is(err, ErrOrderV2Qualification) || len(f.fake.specs) != 0 {
			t.Fatalf("changed mandatory tool was not refused before creation: %v (%d guests)", err, len(f.fake.specs))
		}
	})
	t.Run("tampered scope seal", func(t *testing.T) {
		f := newQualifyV2Fixture(t)
		seal, err := evidence.SealOrder(evidence.OrderKindScopeV2, f.input.Scope, f.desk.journal.key)
		if err != nil {
			t.Fatal(err)
		}
		f.input.ScopeSeal = seal
		replay := f.input.Scope.Checks["replay"]
		replay.Expected = "C,D"
		f.input.Scope.Checks["replay"] = replay
		if _, err := f.run(t); !errors.Is(err, ErrOrderV2Qualification) || len(f.fake.specs) != 0 {
			t.Fatalf("tampered scope seal was not refused: %v (%d guests)", err, len(f.fake.specs))
		}
	})
	t.Run("missing required document", func(t *testing.T) {
		f := newQualifyV2Fixture(t)
		f.input.Scope.Files = slices.DeleteFunc(f.input.Scope.Files, func(name string) bool { return name == "sbom.json" })
		if _, err := f.run(t); !errors.Is(err, ErrOrderV2Qualification) || len(f.fake.specs) != 0 {
			t.Fatalf("missing required document was not refused: %v (%d guests)", err, len(f.fake.specs))
		}
	})
	t.Run("unbounded criteria", func(t *testing.T) {
		f := newQualifyV2Fixture(t)
		for index := 0; index <= orderV2QualifMaxObligations; index++ {
			f.input.Scope.Obligations = append(f.input.Scope.Obligations, evidence.OrderV2Obligation{
				ID: fmt.Sprintf("extra-%d", index), Check: "replay", Task: "storage",
			})
		}
		if _, err := f.run(t); !errors.Is(err, ErrOrderV2Qualification) || len(f.fake.specs) != 0 {
			t.Fatalf("unbounded criteria were not refused: %v (%d guests)", err, len(f.fake.specs))
		}
	})
}

func TestV2QualificationAcceptsAuthorizedScopeSeal(t *testing.T) {
	f := newQualifyV2Fixture(t)
	seal, err := evidence.SealOrder(evidence.OrderKindScopeV2, f.input.Scope, f.desk.journal.key)
	if err != nil {
		t.Fatal(err)
	}
	f.input.ScopeSeal = seal
	result, err := f.run(t)
	if err != nil {
		t.Fatal(err)
	}
	if !result.Decision.Ready || result.Bundle.Scope.Digest != seal.Digest || result.Candidate.ScopeDigest != seal.Digest {
		t.Fatalf("a pre-authorized scope seal was not preserved: %+v", result.Decision)
	}
}

func TestV2QualificationPatchChangesBindEverySide(t *testing.T) {
	rename := []byte("diff --git a/src/old.go b/src/new.go\nsimilarity index 90%\nrename from src/old.go\nrename to src/new.go\n")
	changes, err := orderV2QualifPatchChanges(rename)
	if err != nil || len(changes) != 1 || changes[0].Before != "src/old.go" || changes[0].After != "src/new.go" {
		t.Fatalf("rename sides were not captured: %+v %v", changes, err)
	}
	deleted := []byte("diff --git a/src/gone.go b/src/gone.go\ndeleted file mode 100644\n--- a/src/gone.go\n+++ /dev/null\n@@ -1 +0,0 @@\n-gone\n")
	changes, err = orderV2QualifPatchChanges(deleted)
	if err != nil || len(changes) != 1 || changes[0].Before != "src/gone.go" || changes[0].After != "" {
		t.Fatalf("deletion was not captured: %+v %v", changes, err)
	}
	added := []byte("diff --git a/src/fresh.go b/src/fresh.go\nnew file mode 100644\n--- /dev/null\n+++ b/src/fresh.go\n@@ -0,0 +1 @@\n+fresh\n")
	changes, err = orderV2QualifPatchChanges(added)
	if err != nil || len(changes) != 1 || changes[0].Before != "" || changes[0].After != "src/fresh.go" {
		t.Fatalf("addition was not captured: %+v %v", changes, err)
	}
	if _, err := orderV2QualifPatchChanges([]byte("not a patch\n")); err == nil {
		t.Fatal("a malformed patch was accepted")
	}
}

func TestV2QualificationMediaBindingAndRedaction(t *testing.T) {
	t.Run("bounded sanitization", func(t *testing.T) {
		f := newQualifyV2Fixture(t)
		result, err := f.run(t)
		if err != nil || !result.Decision.Ready {
			t.Fatalf("visible qualification failed: %v %+v", err, result.Decision)
		}
		page := qualifyV2ResultByID(t, result, "page")
		if page.Status != evidence.OrderV2StatusPass || page.MediaRef == "" || page.Proof != "" ||
			page.RawProofDigest == "" || page.FixtureDigest != f.input.Scope.Checks["page"].FixtureDigest {
			t.Fatalf("visible observation is not media-bound: %+v", page)
		}
	})
	t.Run("redactions are mandatory", func(t *testing.T) {
		f := newQualifyV2Fixture(t)
		f.fake.faults.redactionsZero = true
		if _, err := f.run(t); !errors.Is(err, ErrOrderV2Qualification) {
			t.Fatalf("unredacted media was accepted: %v", err)
		}
	})
	t.Run("derivative must differ from raw", func(t *testing.T) {
		f := newQualifyV2Fixture(t)
		f.fake.faults.sameDerivative = true
		if _, err := f.run(t); !errors.Is(err, ErrOrderV2Qualification) {
			t.Fatalf("raw capture was accepted as its own derivative: %v", err)
		}
	})
	t.Run("omitted capture blocks readiness", func(t *testing.T) {
		f := newQualifyV2Fixture(t)
		f.fake.faults.captureOmit = true
		result, err := f.run(t)
		if err != nil {
			t.Fatal(err)
		}
		if page := qualifyV2ResultByID(t, result, "page"); page.Status != evidence.OrderV2StatusMissing {
			t.Fatalf("omitted capture was not recorded as missing: %+v", page)
		}
		if result.Decision.Ready || result.Decision.ReworkEligible || !strings.Contains(result.Decision.Hold, "missing") {
			t.Fatalf("omitted capture did not block readiness: %+v", result.Decision)
		}
	})
	t.Run("capture from another package", func(t *testing.T) {
		f := newQualifyV2Fixture(t)
		f.fake.faults.captureWrongPackage = true
		if _, err := f.run(t); !errors.Is(err, ErrOrderV2Qualification) {
			t.Fatalf("older-package capture was accepted: %v", err)
		}
	})
	t.Run("captured behavior is wrong", func(t *testing.T) {
		f := newQualifyV2Fixture(t)
		f.fake.faults.captureMismatch = true
		result, err := f.run(t)
		if err != nil {
			t.Fatal(err)
		}
		if page := qualifyV2ResultByID(t, result, "page"); page.Status != evidence.OrderV2StatusFail {
			t.Fatalf("wrong visible behavior was not measured: %+v", page)
		}
		if result.Decision.Ready || result.Decision.NeedsAuthorization || !result.Decision.ReworkEligible {
			t.Fatalf("in-scope visible failure was not repair eligible: %+v", result.Decision)
		}
	})
}

func TestV2QualificationTamperedInputsRefused(t *testing.T) {
	setRepository := func(f *qualifyV2Fixture, mutate func(*OrderV2AssembledRepository)) {
		repository := f.input.Repositories["api"]
		mutate(&repository)
		f.input.Repositories["api"] = repository
	}
	projectionIndex := func(f *qualifyV2Fixture, name string) int {
		repository := f.input.Repositories["api"]
		for index, file := range repository.Files {
			if file.Path == name {
				return index
			}
		}
		t.Fatalf("missing projection file %q", name)
		return -1
	}
	cases := []struct {
		name        string
		wantNoGuest bool
		mutate      func(*qualifyV2Fixture)
	}{
		{"substituted attempt patch", true, func(f *qualifyV2Fixture) {
			f.input.Attempts[0].Patch = []byte("diff --git a/src/store/replay.go b/src/store/replay.go\n")
		}},
		{"attempt outside grant", true, func(f *qualifyV2Fixture) {
			patch := []byte("diff --git a/src/other/escape.go b/src/other/escape.go\n--- a/src/other/escape.go\n+++ b/src/other/escape.go\n@@ -1 +1 @@\n-a\n+b\n")
			f.input.Attempts[0].Patch = patch
			f.input.Attempts[0].Attempt.PatchDigest = digestOfBytes(patch)
			f.input.Attempts[0].Attempt.Paths = []string{"src/other/escape.go"}
		}},
		{"attempt paths differ from patch", true, func(f *qualifyV2Fixture) {
			f.input.Attempts[0].Attempt.Paths = []string{"src/store/other.go"}
		}},
		{"combined patch differs from captures", true, func(f *qualifyV2Fixture) {
			setRepository(f, func(repository *OrderV2AssembledRepository) {
				repository.Patch = bytes.Join([][]byte{repository.Patch, []byte("diff --git a/docs/extra.md b/docs/extra.md\n--- a/docs/extra.md\n+++ b/docs/extra.md\n@@ -1 +1 @@\n-a\n+b\n")}, nil)
			})
		}},
		{"approved base changed", true, func(f *qualifyV2Fixture) {
			setRepository(f, func(repository *OrderV2AssembledRepository) { repository.Base = strings.Repeat("9", 40) })
		}},
		{"substituted projection content", true, func(f *qualifyV2Fixture) {
			setRepository(f, func(repository *OrderV2AssembledRepository) {
				repository.Files[projectionIndex(f, "README.md")].Data = []byte("substituted\n")
			})
		}},
		{"projection traversal", true, func(f *qualifyV2Fixture) {
			setRepository(f, func(repository *OrderV2AssembledRepository) {
				repository.Files[projectionIndex(f, "README.md")].Path = "../escape.md"
			})
		}},
		{"projection git metadata", true, func(f *qualifyV2Fixture) {
			setRepository(f, func(repository *OrderV2AssembledRepository) {
				repository.Files[projectionIndex(f, "README.md")].Path = ".git/config"
			})
		}},
		{"projection omits changed file", true, func(f *qualifyV2Fixture) {
			setRepository(f, func(repository *OrderV2AssembledRepository) {
				index := projectionIndex(f, "src/store/replay.go")
				repository.Files = slices.Delete(repository.Files, index, index+1)
			})
		}},
		{"previous receipt without history", true, func(f *qualifyV2Fixture) {
			f.input.PreviousReceipt = digestOfBytes([]byte("prior receipt"))
		}},
		{"shadow mode", true, func(f *qualifyV2Fixture) { f.desk.cfg.Orders.V2Mode = V2Shadow }},
		{"builder package mismatch", false, func(f *qualifyV2Fixture) { f.fake.faults.builderDigestMismatch = true }},
		{"installer failed", false, func(f *qualifyV2Fixture) { f.fake.faults.installFails = true }},
		{"verifier wrong target", false, func(f *qualifyV2Fixture) { f.fake.faults.wrongTarget = true }},
		{"verifier swapped proof", false, func(f *qualifyV2Fixture) { f.fake.faults.swapProof = true }},
		{"verifier stale challenge", false, func(f *qualifyV2Fixture) { f.fake.faults.staleChallenge = true }},
		{"verifier extra observation", false, func(f *qualifyV2Fixture) { f.fake.faults.extra = true }},
		{"verifier older package", false, func(f *qualifyV2Fixture) { f.fake.faults.wrongPackage = true }},
		{"missing supporting document", false, func(f *qualifyV2Fixture) { f.fake.faults.missingSBOM = true }},
		{"capture wrong target", false, func(f *qualifyV2Fixture) { f.fake.faults.captureWrongTarget = true }},
		{"unconfirmed teardown", false, func(f *qualifyV2Fixture) { f.fake.faults.destroyFails = true }},
		{"unconfirmed cleanup", false, func(f *qualifyV2Fixture) { f.fake.faults.cleanupUnconfirmed = true }},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			f := newQualifyV2Fixture(t)
			testCase.mutate(f)
			if _, err := f.run(t); !errors.Is(err, ErrOrderV2Qualification) {
				t.Fatalf("tampered input was accepted: %v", err)
			}
			if testCase.wantNoGuest && len(f.fake.specs) != 0 {
				t.Fatalf("refused input still created a guest")
			}
			if testCase.name == "installer failed" && len(f.fake.Live()) != 0 {
				t.Fatalf("failed installer leaked its target: %v", f.fake.Live())
			}
		})
	}
}

func TestV2QualificationBuilderProjectionAndExclusions(t *testing.T) {
	f := newQualifyV2Fixture(t)
	if _, err := f.run(t); err != nil {
		t.Fatal(err)
	}
	want := []string{"README.md", "src/export/client.go", "src/store/replay.go"}
	if !slices.Equal(f.fake.builderSaw, want) {
		t.Fatalf("builder did not receive exactly the approved projection: %v", f.fake.builderSaw)
	}
	if f.fake.builderExcluded || f.fake.builderGit {
		t.Fatalf("builder saw an excluded file or Git metadata: excluded=%v git=%v", f.fake.builderExcluded, f.fake.builderGit)
	}
	if len(f.fake.targetSaw) != 2 || f.fake.targetSaw[0] != ".esf-input.json" || f.fake.targetSaw[1] != "package.bin" {
		t.Fatalf("target received more than the exact package: %v", f.fake.targetSaw)
	}
	for _, name := range f.fake.verifierSaw {
		if strings.HasPrefix(name, "repo-") || name == evidence.OrderV2TrialInstructionsFile {
			t.Fatalf("verifier received candidate source or reviewer instructions: %v", f.fake.verifierSaw)
		}
	}
	foundPatch := false
	for _, name := range f.fake.verifierSaw {
		if name == evidence.OrderV2SourcePatchName("api") {
			foundPatch = true
		}
	}
	if !foundPatch {
		t.Fatalf("verifier did not receive the combined source patch: %v", f.fake.verifierSaw)
	}
	for _, name := range f.fake.captureSaw {
		if name == evidence.OrderV2TrialInstructionsFile || strings.HasPrefix(name, "repo-") {
			t.Fatalf("capture guest received protected data: %v", f.fake.captureSaw)
		}
	}
}

func TestV2QualificationGuardedCreation(t *testing.T) {
	unguarded := newQualifyV2Fixture(t)
	unguarded.fake.guard = nil
	if _, err := unguarded.run(t); !errors.Is(err, ErrOrderV2Qualification) {
		t.Fatalf("unguarded qualification provider was accepted: %v", err)
	}
	if len(unguarded.fake.specs) != 0 || len(unguarded.fake.Created()) != 0 {
		t.Fatalf("unguarded qualification created a guest: %v", unguarded.fake.Created())
	}

	f := newQualifyV2Fixture(t)
	spec := sandbox.Spec{
		Template: f.input.Pins.Template,
		Metadata: map[string]string{
			v2MetadataOrigin:  v2OriginV2,
			v2MetadataOrder:   f.input.OrderID,
			v2MetadataEffect:  "qualification-unclaimed",
			v2MetadataPurpose: "qualification-builder",
		},
	}
	if _, err := f.fake.Create(t.Context(), spec); err == nil {
		t.Fatal("direct unclaimed qualification guest creation was admitted")
	}
	if len(f.fake.specs) != 0 || len(f.fake.Created()) != 0 {
		t.Fatalf("unclaimed qualification guest reached the provider: %v", f.fake.Created())
	}
	if _, err := f.run(t); err != nil {
		t.Fatalf("guarded qualification failed: %v", err)
	}
	if len(f.fake.specs) != 4 || len(f.fake.Created()) != 4 || len(f.fake.Live()) != 0 {
		t.Fatalf("qualification did not create and destroy one guest per phase: specs=%d created=%v live=%v",
			len(f.fake.specs), f.fake.Created(), f.fake.Live())
	}
	for _, created := range f.fake.specs {
		if created.Metadata[v2MetadataClaim] == "" || created.Metadata[v2MetadataClaim] == "qualification-unclaimed" ||
			!strings.HasPrefix(created.Metadata[v2MetadataEffect], "qualification-"+strings.TrimPrefix(created.Metadata[v2MetadataPurpose], "qualification-")+"-") {
			t.Fatalf("qualification guest is missing its creation claim: %+v", created.Metadata)
		}
	}
	if _, err := f.fake.Create(t.Context(), f.fake.specs[0]); err == nil {
		t.Fatal("a consumed qualification first-use token created a second guest")
	}
	if status := v2MustBudget(t, f.desk); status.Balanced() == false || status.OpenMicros != 0 {
		t.Fatalf("qualification left its reservation open or unbalanced: %+v", status)
	}
}

func TestV2QualificationRiskHoldWithPassingAndFailingChecks(t *testing.T) {
	t.Run("passing checks with unauthorized paths", func(t *testing.T) {
		f := newQualifyV2Fixture(t)
		f.setRiskPolicy(t, false)
		result, err := f.run(t)
		if err != nil {
			t.Fatal(err)
		}
		if !result.Decision.ProductVerified || result.Decision.Ready || !result.Decision.NeedsAuthorization || result.Decision.ReworkEligible {
			t.Fatalf("passing checks did not hold for authorization: %+v", result.Decision)
		}
		if result.Decision.Risk.Tier != RiskTierHumanApproval || !strings.Contains(result.Decision.Hold, "grant") {
			t.Fatalf("unexpected authorization hold: %+v", result.Decision)
		}
		if !result.Verdict.MachineReady {
			t.Fatalf("the evidence itself should still be machine ready: %+v", result.Verdict)
		}
	})
	t.Run("failed check with unauthorized paths", func(t *testing.T) {
		f := newQualifyV2Fixture(t)
		f.setRiskPolicy(t, false)
		f.fake.faults.duplicate = true
		result, err := f.run(t)
		if err != nil {
			t.Fatal(err)
		}
		if result.Decision.ProductVerified || result.Decision.Ready || !result.Decision.NeedsAuthorization || result.Decision.ReworkEligible {
			t.Fatalf("failed check did not hold for authorization: %+v", result.Decision)
		}
		if result.Decision.Risk.Tier != RiskTierHumanApproval {
			t.Fatalf("path risk was not evaluated on failure: %+v", result.Decision.Risk)
		}
	})
	t.Run("authorized in-scope failure may repair", func(t *testing.T) {
		f := newQualifyV2Fixture(t)
		f.fake.faults.duplicate = true
		result, err := f.run(t)
		if err != nil {
			t.Fatal(err)
		}
		if result.Decision.Ready || result.Decision.NeedsAuthorization || !result.Decision.ReworkEligible {
			t.Fatalf("in-scope failure was not repair eligible: %+v", result.Decision)
		}
	})
	t.Run("authorized missing evidence never repairs", func(t *testing.T) {
		f := newQualifyV2Fixture(t)
		f.fake.faults.omit = true
		result, err := f.run(t)
		if err != nil {
			t.Fatal(err)
		}
		if result.Decision.ReworkEligible || !strings.Contains(result.Decision.Hold, "missing") {
			t.Fatalf("missing evidence was routed to repair: %+v", result.Decision)
		}
	})
	t.Run("undetermined votes hold", func(t *testing.T) {
		f := newQualifyV2Fixture(t)
		f.input.Authorization.Votes = -1
		result, err := f.run(t)
		if err != nil {
			t.Fatal(err)
		}
		if result.Decision.Ready || result.Decision.ReworkEligible || !result.Decision.NeedsAuthorization ||
			!strings.Contains(result.Decision.Hold, "unusable") {
			t.Fatalf("undetermined votes did not hold: %+v", result.Decision)
		}
	})
}

func TestV2QualificationTamperedBundleRejectedOffline(t *testing.T) {
	f := newQualifyV2Fixture(t)
	result, err := f.run(t)
	if err != nil {
		t.Fatal(err)
	}
	options := evidence.OrderV2VerifyOptions{PublicKeys: []ed25519.PublicKey{f.desk.journal.pub}}
	if _, err := evidence.VerifyOrderV2(qualifyV2CloneBundle(result.Bundle), options); err != nil {
		t.Fatalf("the untouched bundle must verify: %v", err)
	}
	cases := []struct {
		name   string
		mutate func(*evidence.OrderV2Bundle)
	}{
		{"phase receipt", func(bundle *evidence.OrderV2Bundle) {
			var candidate evidence.OrderV2Candidate
			if err := json.Unmarshal(bundle.Candidate.Payload, &candidate); err != nil {
				t.Fatal(err)
			}
			receipt := candidate.Phases[evidence.OrderV2PhaseTarget]
			receipt.CubeID = "swapped-target"
			candidate.Phases[evidence.OrderV2PhaseTarget] = receipt
			bundle.Candidate.Payload, _ = json.Marshal(candidate)
		}},
		{"candidate payload", func(bundle *evidence.OrderV2Bundle) {
			var candidate evidence.OrderV2Candidate
			if err := json.Unmarshal(bundle.Candidate.Payload, &candidate); err != nil {
				t.Fatal(err)
			}
			candidate.Challenge = "tampered-challenge"
			bundle.Candidate.Payload, _ = json.Marshal(candidate)
		}},
		{"package bytes", func(bundle *evidence.OrderV2Bundle) {
			bundle.Attachments["package.bin"] = []byte("different package")
		}},
		{"missing trial instructions", func(bundle *evidence.OrderV2Bundle) {
			delete(bundle.Attachments, evidence.OrderV2TrialInstructionsFile)
		}},
		{"swapped sanitized media", func(bundle *evidence.OrderV2Bundle) {
			bundle.Attachments[evidence.OrderV2MediaName("page", "png")] = []byte("unredacted capture")
		}},
		{"raw media exported", func(bundle *evidence.OrderV2Bundle) {
			bundle.Attachments["raw-page.bin"] = []byte("raw capture")
		}},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			bundle := qualifyV2CloneBundle(result.Bundle)
			testCase.mutate(&bundle)
			if _, err := evidence.VerifyOrderV2(bundle, options); err == nil {
				t.Fatalf("tampered %s verified offline", testCase.name)
			}
		})
	}
}

// unguardedQualifyProvider knows a guard value but does not implement
// V2GuardedProvider, so qualification must refuse it until a factory wrapper
// supplies the provider-side proof.
type unguardedQualifyProvider struct {
	inner *qualifyV2Provider
	guard *V2CreateGuard
}

func (p unguardedQualifyProvider) Name() string { return p.inner.Name() }
func (p unguardedQualifyProvider) Capabilities() sandbox.Capabilities {
	return p.inner.Capabilities()
}
func (p unguardedQualifyProvider) Create(ctx context.Context, spec sandbox.Spec) (sandbox.Sandbox, error) {
	return p.inner.Create(ctx, spec)
}
func (p unguardedQualifyProvider) Reattach(ctx context.Context, id string) (sandbox.Sandbox, error) {
	return p.inner.Reattach(ctx, id)
}
func (p unguardedQualifyProvider) Destroy(ctx context.Context, id string) error {
	return p.inner.Destroy(ctx, id)
}
func (p unguardedQualifyProvider) List(ctx context.Context) ([]sandbox.Info, error) {
	return p.inner.List(ctx)
}
func (p unguardedQualifyProvider) Ping(ctx context.Context) error { return p.inner.Ping(ctx) }

func TestV2QualificationRequiresProviderGuardProof(t *testing.T) {
	f := newQualifyV2Fixture(t)
	f.fake.guard = nil
	known := NewV2CreateGuard()
	raw := unguardedQualifyProvider{inner: f.fake, guard: known}
	if _, err := f.desk.QualifyOrderV2(t.Context(), raw, f.input); !errors.Is(err, ErrOrderV2Qualification) {
		t.Fatalf("provider without V2GuardedProvider proof was accepted: %v", err)
	}
	if len(f.fake.specs) != 0 || len(f.fake.Created()) != 0 {
		t.Fatalf("unproven qualification provider created a guest: %v", f.fake.Created())
	}
	wrapped, err := NewV2GuardedProvider(raw, known)
	if err != nil {
		t.Fatalf("wrap qualification provider with factory guard: %v", err)
	}
	if _, err := v2CreateGuardFor(raw); err == nil {
		t.Fatal("unwrapped qualification provider satisfied the guard proof")
	}
	if guard, err := v2CreateGuardFor(wrapped); err != nil || guard != known {
		t.Fatalf("wrapped qualification provider did not satisfy the guard proof: %v %v", guard, err)
	}
	spec := sandbox.Spec{
		Template: f.input.Pins.Template,
		Metadata: map[string]string{
			v2MetadataOrigin:  v2OriginV2,
			v2MetadataOrder:   f.input.OrderID,
			v2MetadataEffect:  "qualification-unclaimed-proof",
			v2MetadataPurpose: "qualification-builder",
		},
	}
	if _, err := wrapped.Create(t.Context(), spec); err == nil {
		t.Fatal("wrapped qualification provider admitted an unclaimed direct create")
	}
	if len(f.fake.specs) != 0 || len(f.fake.Created()) != 0 {
		t.Fatalf("unclaimed qualification create reached the provider: %v", f.fake.Created())
	}
	if _, err := f.desk.QualifyOrderV2(t.Context(), wrapped, f.input); err != nil {
		t.Fatalf("wrapped provider qualification failed: %v", err)
	}
	if len(f.fake.Created()) != 4 || len(f.fake.Live()) != 0 {
		t.Fatalf("wrapped qualification did not create and clean four guests: %v live=%v", f.fake.Created(), f.fake.Live())
	}
	if status := v2MustBudget(t, f.desk); status.OpenMicros != 0 || !status.Balanced() {
		t.Fatalf("wrapped qualification left an open or unbalanced reservation: %+v", status)
	}
}

func qualifyV2CreatedGuest(t *testing.T, p *qualifyV2Provider, phase string) string {
	t.Helper()
	prefix := "create:" + phase + ":"
	for _, event := range p.events {
		if strings.HasPrefix(event, prefix) {
			return strings.TrimPrefix(event, prefix)
		}
	}
	t.Fatalf("no created guest recorded for phase %s: %v", phase, p.events)
	return ""
}

func v2ReservationForGuest(t *testing.T, desk *V2Desk, orderID, guestID string) V2Reservation {
	t.Helper()
	order, _, err := desk.Load(orderID)
	if err != nil {
		t.Fatal(err)
	}
	budget, err := v2OrderBudget(&order)
	if err != nil {
		t.Fatal(err)
	}
	for _, reservation := range budget.Reservations {
		if reservation.CubeID == guestID {
			return reservation
		}
	}
	t.Fatalf("no reservation is bound to guest %s", guestID)
	return V2Reservation{}
}

func TestV2QualificationTeardownErrorsArePropagated(t *testing.T) {
	cases := []struct {
		name         string
		phase        string
		wantPhase    string
		wantTeardown string
		guestLive    bool
		configure    func(*qualifyV2Fixture)
	}{
		{
			name: "phase destroy failure", phase: "builder",
			wantPhase: "builder phase failed", wantTeardown: "cannot destroy qualification guest", guestLive: true,
			configure: func(f *qualifyV2Fixture) {
				f.fake.faults.builderDigestMismatch = true
				f.fake.faults.destroyFailsPhase = "builder"
			},
		},
		{
			name: "phase list failure", phase: "builder",
			wantPhase: "builder phase failed", wantTeardown: "cannot confirm qualification cleanup", guestLive: false,
			configure: func(f *qualifyV2Fixture) {
				f.fake.faults.builderDigestMismatch = true
				f.fake.faults.listFails = true
			},
		},
		{
			name: "wrong template destroy failure", phase: "target",
			wantPhase: "guest came from the wrong template", wantTeardown: "cannot destroy qualification guest", guestLive: true,
			configure: func(f *qualifyV2Fixture) {
				f.fake.faults.wrongTemplate = true
				f.fake.faults.destroyFailsPhase = "target"
			},
		},
		{
			name: "wrong template list failure", phase: "target",
			wantPhase: "guest came from the wrong template", wantTeardown: "cannot confirm qualification cleanup", guestLive: false,
			configure: func(f *qualifyV2Fixture) {
				f.fake.faults.wrongTemplate = true
				f.fake.faults.listFailsTarget = true
			},
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			f := newQualifyV2Fixture(t)
			testCase.configure(f)
			if _, err := f.run(t); !errors.Is(err, ErrOrderV2Qualification) {
				t.Fatalf("qualification teardown failure was not reported: %v", err)
			} else {
				for _, want := range []string{testCase.wantPhase, testCase.wantTeardown} {
					if !strings.Contains(err.Error(), want) {
						t.Fatalf("qualification error lost %q: %v", want, err)
					}
				}
			}
			guestID := qualifyV2CreatedGuest(t, f.fake, testCase.phase)
			reservation := v2ReservationForGuest(t, f.desk, f.input.OrderID, guestID)
			if reservation.Status != V2ReservationOpen || reservation.Phase != V2PhaseVerification {
				t.Fatalf("failed teardown did not leave the phase reservation open: %+v", reservation)
			}
			if slices.Contains(f.fake.Live(), guestID) != testCase.guestLive {
				t.Fatalf("guest %s live=%v, want live=%v (live=%v)", guestID, slices.Contains(f.fake.Live(), guestID), testCase.guestLive, f.fake.Live())
			}
			status := v2MustBudget(t, f.desk)
			if status.OpenMicros != reservation.Micros ||
				status.Phases[V2PhaseVerification].OpenMicros != reservation.Micros {
				t.Fatalf("qualification reservation state was lost: reservation=%+v status=%+v", reservation, status)
			}
		})
	}
}
