package factory

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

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
