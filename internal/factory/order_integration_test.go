package factory

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/mitkox/esf/internal/agentharness"
	"github.com/mitkox/esf/internal/evidence"
	"github.com/mitkox/esf/internal/repository"
	"github.com/mitkox/esf/internal/sandbox"
	"github.com/mitkox/esf/internal/spec"
)

// Exercise the actual journal and execution path with synthetic identities,
// a local Git remote and controlled substitutes for the external programs.
func TestOrderIntegration(t *testing.T)        { runOrderIntegration(t, false, nil) }
func TestOrderIntegrationReturns(t *testing.T) { runOrderIntegration(t, true, nil) }
func runOrderIntegration(t *testing.T, rework bool, dispatch func(*OrderDesk, *Runtime, OrderRef)) {
	d, key, access := grantFixture(t)
	s, seq := orderReviewState(t, d)
	remote, base := publicationTestRepositoryWithContent(t, "A,A\n")
	repo := d.policy.Repositories["api"]
	repo.Base = base
	d.policy.Repositories["api"] = repo
	socketDir, err := os.MkdirTemp("", "esf-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(socketDir) })

	agent := orderFixtureAgent{}
	registry := agentharness.NewRegistry()
	if err = registry.Register(agent); err != nil {
		t.Fatal(err)
	}
	hc := HarnessConfig{Type: "generic", Executable: "/opt/fixture", Model: agent.Model()}
	d.cfg.Harnesses = map[string]HarnessConfig{agent.Name(): hc}
	observer, observerKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	d.policy.Runtime = OrderRuntime{
		Template: "trusted", UID: 1000, TimeoutSeconds: 10, AllowOut: []string{"approved.test"},
		ObserverKey: observer, SocketPath: filepath.Join(socketDir, "observer.sock"), ControlURL: "https://allowed.test/health", PolicyDigest: digestOf("policy"),
		Model: agent.Model(), Harness: agent.Name(), HarnessDigest: digestOf(hc), PromptVersion: "v1",
		Builder: OrderProgram{"/opt/build", digestOf("build")}, Installer: OrderProgram{"/opt/install", digestOf("install")}, Verifier: OrderProgram{"/opt/verify", digestOf("verify")},
	}
	d.policy.WorkType = "feature"
	d.policy.Environment = "test"
	d.policy.ContextBytes = 64 << 10
	d.policy.Options = nil
	d.policy.Catalog = spec.Catalog{
		Items:  map[string]spec.Item{"storage": {Repository: "api", Paths: []string{"service.go"}}},
		Checks: map[string]spec.Check{"replay": {Expected: "A,B", Unit: "keys", FixtureDigest: digestOfBytes([]byte("replay-after-restart")), ToolDigest: d.policy.Runtime.Verifier.Digest, Mandatory: true}},
	}
	if rework {
		d.policy.Options = map[string]string{"B": "sites", "sorted": "sort"}
		for _, name := range d.policy.Options {
			check := d.policy.Catalog.Checks["replay"]
			check.Mandatory = false
			check.ReturnFor = "unique"
			if name == "sort" {
				check.ReturnFor = "ordered"
			}
			d.policy.Catalog.Checks[name] = check
		}
	}
	proposal := s.Draft.Proposal
	proposal.Criteria[0] = spec.Criterion{ID: "unique", Given: "A and B", When: "events replay after restart", Requirement: "retain each key once", Check: "replay", Expected: "A,B", Unit: "keys", Sources: []string{"product/unique"}, Items: []string{"storage"}}
	if rework {
		extra := proposal.Criteria[0]
		extra.ID, extra.Requirement = "ordered", "retain stable key ordering"
		proposal.Criteria = append(proposal.Criteria, extra)
	}
	s.Draft, err = spec.Compile(s.Inputs, proposal, d.policy.Catalog, nil)
	if err != nil || len(s.Draft.Blockers) > 0 {
		t.Fatalf("compile: %v, %v", err, s.Draft.Blockers)
	}
	s.Policy = digestOf(d.policy)
	if err = d.freeze(&s); err != nil {
		t.Fatal(err)
	}
	if err = d.journal.append(s.ID, seq, "fixture-scope", s); err != nil {
		t.Fatal(err)
	}
	authorizeFixture(t, d, key, access)
	s, _ = orderReviewState(t, d)
	ref := orderReference(s)
	provider := &qualificationProvider{Fake: sandbox.NewFake(), t: t, d: d, remote: remote, meterKey: observerKey}
	if rework {
		provider.fault = "additional"
	}
	runtime := &Runtime{Config: d.cfg, Provider: provider, Repos: repository.New([]string{repo.Source}), Harnesses: registry}
	run := func(ready bool) {
		t.Helper()
		if dispatch != nil {
			dispatch(d, runtime, ref)
			return
		}
		for _, phase := range []string{"agent", "qualification"} {
			jobs, err := d.reserve(ref)
			if err != nil || len(jobs) != 1 {
				t.Fatalf("%s reservation: %v, %v", phase, jobs, err)
			}
			result, err := d.execute(t.Context(), runtime, jobs[0])
			if err != nil {
				t.Fatalf("%s execution: %v", phase, err)
			}
			done, err := d.join(ref, []string{result})
			if err != nil || done != (ready && phase == "qualification") {
				t.Fatalf("%s join: done=%t, %v", phase, done, err)
			}
		}
	}
	run(true)
	s, _ = orderReviewState(t, d)
	if s.Stage != "ArtifactReady" || !s.Receipt.IsZero() || s.Attempts != 1 || s.Spent != 150 || len(provider.Created()) != 4 || len(provider.Live()) != 0 {
		t.Fatalf("stage %s, hold %s, receipt %q, attempts %d, reserved %d, guests %v, live %v", s.Stage, s.Hold, s.Receipt.Digest, s.Attempts, s.Spent, provider.Created(), provider.Live())
	}
	reserved := int64(150)
	if rework {
		first := s.Candidate.Digest
		for i, option := range []string{"B", "sorted"} {
			check := d.policy.Options[option]
			f := OrderFeedback{ID: check, Text: "review " + check, Criterion: d.policy.Catalog.Checks[check].ReturnFor, Item: "storage", Option: option, Check: check}
			if stage, err := orderReviewVote(t, d, key, "r1", "review", "return", OrderAnswer{Feedback: []OrderFeedback{f}}); err != nil || stage != "Running" {
				t.Fatalf("return %v: %s %v", i, stage, err)
			}
			s, _ = orderReviewState(t, d)
			ref = orderReference(s)
			if i == 0 {
				provider.fault = "one return"
				run(true)
				continue
			}
			provider.fault = "regression"
			run(false)
			s, _ = orderReviewState(t, d)
			rows := orderRows(s.Prior[len(s.Prior)-1])
			if s.Stage != "Running" || rows["sites"].Status != "FAIL" || rows["sort"].Status != "PASS" {
				t.Fatal("did not rematch prior conditions", s.Stage, rows)
			}
			if _, err := orderReviewVote(t, d, key, "r1", "review", "attest", OrderAnswer{}); err == nil {
				t.Fatal("attested regressed candidate")
			}
			provider.fault = "two returns"
			run(true)
		}
		s, _ = orderReviewState(t, d)
		if s.Generation != 4 || len(s.History) != 2 || s.Candidate.Digest == first || len(provider.Live()) != 0 || orderRows(s.Candidate)["sites"].Status != "PASS" {
			t.Fatal("incomplete replacement evidence")
		}
		reserved = 600
	}
	candidate := s.Candidate.Digest
	if stage, err := orderReviewVote(t, d, key, "r1", "review", "attest", OrderAnswer{}); err != nil || stage != "Attested" {
		t.Fatalf("attest: %s, %v", stage, err)
	}
	packet, err := d.Export(s.ID)
	if err != nil {
		t.Fatal(err)
	}
	verdict, err := evidence.VerifyOrder(packet, evidence.OrderVerifyOptions{PublicKeys: []ed25519.PublicKey{d.journal.pub}, CurrentDigest: candidate, AsOf: time.Now()})
	if err != nil || !verdict.Trusted || !verdict.Integrity || !verdict.MachineReady || !verdict.Attested || verdict.Freshness != "current" {
		t.Fatalf("offline receipt: %+v, %v", verdict, err)
	}
	files := packet.Attachments
	if !bytes.Contains(files["source-api.patch"], []byte("+A,B")) || string(files["package.bin"]) != "A,B\n" || string(files["proof-unique.bin"]) != "read keys: A,B" || digestOfBytes(files["attempt-storage.json"]) != s.Run.Outputs["storage"] {
		t.Fatal("packet missing the proven change, installed artifact or independent observation")
	}
	var audit struct {
		Risk           RiskDecision
		Qualification  map[string]orderObservation
		ReservedMicros int64
	}
	if err = json.Unmarshal(files["execution.json"], &audit); err != nil || audit.Risk.Tier != RiskTierHumanApproval || audit.Risk.FailClosed || len(audit.Qualification) != 3 || audit.ReservedMicros != reserved {
		t.Fatalf("execution evidence: %v, %v", audit.Risk, err)
	}
	if got := runPublicationGit(t, remote, "rev-parse", "HEAD"); got != base {
		t.Fatal("attestation moved provider HEAD")
	}
}

type orderFixtureAgent struct{}

func (orderFixtureAgent) Name() string                                     { return "fixture" }
func (orderFixtureAgent) Model() string                                    { return "fixture-v1" }
func (orderFixtureAgent) Provision(context.Context, sandbox.Sandbox) error { return nil }
func (h orderFixtureAgent) Run(ctx context.Context, sb sandbox.Sandbox, task agentharness.Task) (agentharness.Result, error) {
	var packet orderPacket
	if err := decodeOrder([]byte(task.Prompt), &packet); err != nil || packet.Item.ID != "storage" || len(packet.Criteria) == 0 || packet.Criteria[0].ID != "unique" || packet.InputTree == "" || packet.Scope == "" || task.Model != h.Model() {
		return agentharness.Result{}, errors.New("incorrect work packet")
	}
	if packet.Criteria[0].Expected != "" || packet.Generation > 1 && (len(packet.Returns) < 1 || packet.Returns[0].Option != "B") {
		return agentharness.Result{}, errors.New("private expectation or missing option")
	}
	for _, row := range packet.Previous {
		if len(row.Details) > 0 {
			return agentharness.Result{}, errors.New("private observation")
		}
	}
	return agentharness.Result{Harness: h.Name(), Model: h.Model()}, sb.WriteFile(ctx, task.RepositoryDir+"/service.go", []byte("A,B\n"))
}

// Each guest starts one signed meter session after its isolation proof.
// The target's session stays open while the verifier uses its own socket.
func serveOrderIntegrationMeter(t *testing.T, listener net.Listener, key ed25519.PrivateKey, cubeID, policy string, onFinish func()) {
	conn, err := listener.Accept()
	if err != nil {
		return
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	in := json.NewDecoder(conn)
	var reservation, nonce string
	for phase := range 2 {
		var req meterRequest
		if err := in.Decode(&req); err != nil {
			t.Errorf("meter request: %v", err)
			return
		}
		if req.Version != "esf.order-meter.v1" || req.CubeID != cubeID || req.PolicyDigest != policy ||
			req.Reservation != reservation || req.Nonce == nonce || req.LimitMicros < 1 || !req.Deadline.After(time.Now()) {
			t.Error("unbound meter request")
			return
		}
		report := meterReport{Request: req, At: time.Now().UTC(), ReservedMicros: req.LimitMicros, Cost: "reserved", Integrity: "armed", Behavior: "armed"}
		if phase == 1 {
			onFinish()
			report.Cost, report.Integrity, report.Behavior, report.SpentMicros = "reconciled", "pass", "pass", 1
		}
		proof := meterProof{Report: report, Signature: ed25519.Sign(key, orderJSON(report))}
		if err := json.NewEncoder(conn).Encode(proof); err != nil {
			t.Error(err)
			return
		}
		nonce, reservation = req.Nonce, digestOf(proof)
	}
}
