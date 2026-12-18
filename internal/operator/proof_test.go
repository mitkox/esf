package operator

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mitkox/esf/internal/chat"
	"github.com/mitkox/esf/internal/evidence"
	"github.com/mitkox/esf/internal/factory"
	"github.com/mitkox/esf/internal/spec"
)

const proofTestTenant = "11111111-1234-4321-8123-123456789012"

const proofTestOrderID = "v2-proof-order-1"

var proofTestNonceCounter atomic.Uint64

func nextProofNonce() string {
	n := proofTestNonceCounter.Add(1)
	return fmt.Sprintf("%032x", n)
}

func proofDigest(value any) string {
	raw, err := json.Marshal(value)
	if err != nil {
		panic(err)
	}
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:])
}

type proofTestFixture struct {
	dir           string
	cfgPath       string
	socketDir     string
	socket        string
	policyPath    string
	publicKeyPath string
	journalRoot   string
	auditRoot     string
	proofKeyPath  string

	proofKey   ed25519.PrivateKey
	proofPub   ed25519.PublicKey
	readKey    ed25519.PrivateKey
	readPub    ed25519.PublicKey
	journalKey ed25519.PrivateKey
	journalPub ed25519.PublicKey

	policy factory.OrderPolicy
	env    spec.V2Envelope
	frozen spec.V2Frozen

	request  factory.V2Request
	orderID  string
	subject  string
	baseTime time.Time
}

func newProofTestFixture(t *testing.T) *proofTestFixture {
	t.Helper()
	dir := gatewayTestDir(t)
	f := &proofTestFixture{
		dir:           dir,
		cfgPath:       filepath.Join(dir, "proof.json"),
		socketDir:     filepath.Join(dir, "sock"),
		socket:        filepath.Join(dir, "sock", "proof.sock"),
		policyPath:    filepath.Join(dir, "policy.json"),
		publicKeyPath: filepath.Join(dir, "order.pub"),
		journalRoot:   filepath.Join(dir, "journal"),
		auditRoot:     filepath.Join(dir, "audit"),
		orderID:       proofTestOrderID,
		baseTime:      time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC),
	}
	for _, path := range []string{f.socketDir, f.journalRoot, f.auditRoot} {
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	f.proofKeyPath, f.proofKey = writeGatewayKey(t, dir, "proof.key", 0x51)
	f.proofPub = f.proofKey.Public().(ed25519.PublicKey)
	var err error
	f.readPub, f.readKey, err = ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	f.journalPub, f.journalKey, err = ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	publicPEM, err := evidence.EncodePublicKeyPEM(f.journalPub)
	if err != nil {
		t.Fatal(err)
	}
	writeOwnerFile(t, f.publicKeyPath, publicPEM)
	f.policy = factory.OrderPolicy{
		Project:       "power",
		ReadPublicKey: f.readPub,
		Repositories: map[string]factory.OrderRepository{
			"api": {Slug: "acme/api"},
		},
		Approvals: factory.OrderApprovals{
			Tenant:       proofTestTenant,
			ProofKey:     f.proofPub,
			ProofKeyMode: factory.ProofKeyModeDedicated,
			People: map[string]factory.OrderPerson{
				"requester": {Teams: "requester-teams", GitHub: "requester-gh", Roles: []string{"requester"}},
				"sponsor":   {Teams: "sponsor-teams", GitHub: "sponsor-gh", Roles: []string{"owner"}},
				"ana":       {Teams: "ana-teams", GitHub: "ana-gh", Roles: []string{"reviewer"}},
			},
		},
	}
	f.writePolicy(t, nil)
	f.env = spec.V2Envelope{
		Schema:  spec.V2EnvelopeSchema,
		Project: "power",
		People: map[string]spec.V2Person{
			"requester": {Roles: []string{"requester"}},
			"sponsor":   {Roles: []string{"owner"}},
			"ana":       {Roles: []string{"reviewer"}},
		},
		Roles: map[string]int{"reviewer": 1},
	}
	f.env.Seal()
	f.frozen = spec.V2Frozen{Schema: spec.V2FrozenSchema, Project: "power"}
	f.frozen.Seal()
	f.request = factory.V2Request{
		Text: "Add a CSV export of readings for the selected site", Author: "requester",
		Team: "core", Role: "requester", Sponsor: "sponsor", Tenant: proofTestTenant,
		Conversation: "conv-1", RequestID: "req-1", MessageID: "msg-1", At: f.baseTime,
	}
	f.writeJournal(t, nil)
	desk, err := factory.OpenV2ProofDesk(f.readerConfig())
	if err != nil {
		t.Fatalf("open proof desk: %v", err)
	}
	subjects, err := desk.V2ProofSubjects(f.orderID)
	if err != nil || len(subjects) != 1 {
		t.Fatalf("fixture subject = %v, %v", subjects, err)
	}
	f.subject = subjects[0]
	return f
}

func (f *proofTestFixture) readerConfig() factory.V2ProofReaderConfig {
	return factory.V2ProofReaderConfig{
		Project: "power", PolicyFile: f.policyPath, PublicKeyFile: f.publicKeyPath,
		JournalRoot: f.journalRoot, AuditRoot: f.auditRoot,
	}
}

func (f *proofTestFixture) config() *ProofConfig {
	return &ProofConfig{
		Project: "power", PolicyFile: f.policyPath, PublicKeyFile: f.publicKeyPath,
		JournalRoot: f.journalRoot, AuditRoot: f.auditRoot,
		ProofKeyFile: f.proofKeyPath, Socket: f.socket,
	}
}

func (f *proofTestFixture) writeConfig(t *testing.T, mutate func(*ProofConfig)) string {
	t.Helper()
	cfg := f.config()
	if mutate != nil {
		mutate(cfg)
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	writeOwnerFile(t, f.cfgPath, raw)
	return f.cfgPath
}

func (f *proofTestFixture) writePolicy(t *testing.T, mutate func(*factory.OrderPolicy)) {
	t.Helper()
	policy := f.policy
	people := make(map[string]factory.OrderPerson, len(f.policy.Approvals.People))
	for name, person := range f.policy.Approvals.People {
		person.Roles = slices.Clone(person.Roles)
		people[name] = person
	}
	policy.Approvals.People = people
	if mutate != nil {
		mutate(&policy)
	}
	raw, err := json.Marshal(policy)
	if err != nil {
		t.Fatal(err)
	}
	writeOwnerFile(t, f.policyPath, raw)
}

func (f *proofTestFixture) writeJournal(t *testing.T, mutate func(*factory.V2Order, *factory.V2ProposalState)) {
	t.Helper()
	order := factory.V2Order{
		Schema: factory.V2Schema, ID: f.orderID, Project: "power",
		Stage: factory.V2StageScopeReview, Revision: 1,
		Created: f.baseTime, Updated: f.baseTime,
		Inputs: map[string]factory.V2Contribution{}, Actions: map[string]factory.V2Receipt{},
	}
	if err := order.PutUnit("create", f.request); err != nil {
		t.Fatal(err)
	}
	proposal := factory.V2ProposalState{
		Schema: "esf/order/proposal/state/v2", Envelope: f.env, Frozen: f.frozen,
	}
	if mutate != nil {
		mutate(&order, &proposal)
	}
	if err := order.PutUnit("proposal", proposal); err != nil {
		t.Fatal(err)
	}
	snapshot, err := json.Marshal(order)
	if err != nil {
		t.Fatal(err)
	}
	entry := struct {
		Schema   string          `json:"schema"`
		Order    string          `json:"order"`
		Sequence uint64          `json:"sequence"`
		Previous string          `json:"previous"`
		Action   string          `json:"action"`
		Snapshot json.RawMessage `json:"snapshot"`
	}{factory.V2Schema, f.orderID, 1, "", "create", snapshot}
	raw, err := json.Marshal(entry)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	digest := "sha256:" + hex.EncodeToString(sum[:])
	anchor := struct {
		Digest    string `json:"digest"`
		Signature []byte `json:"signature"`
	}{digest, ed25519.Sign(f.journalKey, []byte("esf/order/journal/v2\x00"+digest))}
	proofRaw, err := json.Marshal(anchor)
	if err != nil {
		t.Fatal(err)
	}
	name := "00000000000000000001.json"
	for _, root := range []string{f.journalRoot, f.auditRoot} {
		dir := filepath.Join(root, f.orderID)
		if err = os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	writeOwnerFile(t, filepath.Join(f.journalRoot, f.orderID, name), raw)
	writeOwnerFile(t, filepath.Join(f.auditRoot, f.orderID, name), proofRaw)
}

func (f *proofTestFixture) proofRequest(fixed time.Time, mutate func(*proofRequest)) []byte {
	req := proofRequest{
		Version: factory.OrderProofVersion, Nonce: nextProofNonce(),
		Deadline: fixed.Add(5 * time.Second).UTC(),
		Project:  "power", Order: f.orderID, Subject: f.subject,
		User: "ana", Role: "reviewer", Tenant: proofTestTenant,
		Teams: "ana-teams", GitHub: "ana-gh",
		Evidence: map[string]string{
			"request.json": proofDigest(f.request),
			"scope.json":   f.frozen.Digest,
		},
	}
	if mutate != nil {
		mutate(&req)
	}
	raw, err := json.Marshal(req)
	if err != nil {
		panic(err)
	}
	return raw
}

type runningProofService struct {
	svc    *ProofService
	socket string
	cancel context.CancelFunc
	done   chan error
}

func startProofService(t *testing.T, cfg *ProofConfig, prepared func(*ProofService)) *runningProofService {
	t.Helper()
	svc, err := NewProofService(cfg)
	if err != nil {
		t.Fatalf("NewProofService: %v", err)
	}
	if prepared != nil {
		prepared(svc)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	ready := make(chan string, 1)
	go func() { done <- svc.ServeReady(ctx, func(socket string) { ready <- socket }) }()
	var socket string
	select {
	case socket = <-ready:
	case err := <-done:
		cancel()
		t.Fatalf("proof service stopped before serving: %v", err)
	case <-time.After(3 * time.Second):
		cancel()
		t.Fatal("proof service did not start")
	}
	running := &runningProofService{svc: svc, socket: socket, cancel: cancel, done: done}
	t.Cleanup(func() { running.stop(t) })
	return running
}

func (r *runningProofService) stop(t *testing.T) {
	t.Helper()
	select {
	case <-r.done:
		return
	default:
	}
	r.cancel()
	select {
	case err := <-r.done:
		if err != nil {
			t.Errorf("proof service stopped with error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Error("proof service did not stop")
	}
}

func sendProofRequest(t *testing.T, socket string, raw []byte, terminate bool) ([]byte, error) {
	t.Helper()
	conn, err := net.DialTimeout("unix", socket, 2*time.Second)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	payload := append([]byte(nil), raw...)
	if terminate {
		payload = append(payload, '\n')
	}
	if _, err = conn.Write(payload); err != nil {
		return nil, err
	}
	if unixConn, ok := conn.(*net.UnixConn); ok {
		_ = unixConn.CloseWrite()
	}
	return io.ReadAll(conn)
}

func TestProofServiceConfigValidationFailsClosed(t *testing.T) {
	// Missing config path and missing required JSON fields.
	if _, err := LoadProofConfig(filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Fatal("missing proof config path was accepted")
	}
	f := newProofTestFixture(t)
	writeOwnerFile(t, f.cfgPath, []byte(`{"project":"power"}`))
	if _, err := LoadProofConfig(f.cfgPath); err == nil {
		t.Fatal("incomplete proof config was accepted")
	}
	// Every documented config field is required.
	full, err := json.Marshal(f.config())
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err = json.Unmarshal(full, &fields); err != nil {
		t.Fatal(err)
	}
	for _, required := range []string{
		"project", "policy_file", "public_key_file", "journal_root",
		"audit_root", "proof_key_file", "socket",
	} {
		t.Run("missing "+required, func(t *testing.T) {
			copied := map[string]any{}
			for key, value := range fields {
				if key != required {
					copied[key] = value
				}
			}
			raw, marshalErr := json.Marshal(copied)
			if marshalErr != nil {
				t.Fatal(marshalErr)
			}
			writeOwnerFile(t, f.cfgPath, raw)
			if _, loadErr := LoadProofConfig(f.cfgPath); loadErr == nil {
				t.Fatalf("proof config without %s was accepted", required)
			}
		})
	}
	// Valid base configuration still loads and never exposes private key bytes.
	basePath := f.writeConfig(t, nil)
	cfg, err := LoadProofConfig(basePath)
	if err != nil {
		t.Fatalf("valid proof config: %v", err)
	}
	if !cfg.loaded || len(cfg.proofKey) != ed25519.PrivateKeySize {
		t.Fatal("loaded proof config is missing private state")
	}
	encoded, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "PRIVATE KEY") || strings.Contains(string(encoded), "proofKey") {
		t.Fatalf("marshaled proof config leaked key material: %s", encoded)
	}
	if strings.Contains(fmt.Sprint(cfg), "proof.key") || strings.Contains(cfg.String(), "proof.key") {
		t.Fatalf("formatted proof config leaked key path: %v", cfg)
	}

	cases := []struct {
		name   string
		mutate func(*testing.T, *proofTestFixture) string
	}{
		{"world-readable config", func(t *testing.T, f *proofTestFixture) string {
			path := f.writeConfig(t, nil)
			_ = os.Chmod(path, 0o644)
			return path
		}},
		{"world-readable policy", func(t *testing.T, f *proofTestFixture) string {
			_ = os.Chmod(f.policyPath, 0o644)
			return f.writeConfig(t, nil)
		}},
		{"world-readable proof key", func(t *testing.T, f *proofTestFixture) string {
			_ = os.Chmod(f.proofKeyPath, 0o644)
			return f.writeConfig(t, nil)
		}},
		{"symlinked config", func(t *testing.T, f *proofTestFixture) string {
			path := f.writeConfig(t, nil)
			link := filepath.Join(f.dir, "proof-link.json")
			if err := os.Symlink(path, link); err != nil {
				t.Fatal(err)
			}
			return link
		}},
		{"unknown config field", func(t *testing.T, f *proofTestFixture) string {
			raw, _ := json.Marshal(f.config())
			var values map[string]any
			_ = json.Unmarshal(raw, &values)
			values["teams_url"] = "https://teams.example"
			raw, _ = json.Marshal(values)
			writeOwnerFile(t, f.cfgPath, raw)
			return f.cfgPath
		}},
		{"missing project", func(t *testing.T, f *proofTestFixture) string {
			return f.writeConfig(t, func(c *ProofConfig) { c.Project = "" })
		}},
		{"invalid project", func(t *testing.T, f *proofTestFixture) string {
			return f.writeConfig(t, func(c *ProofConfig) { c.Project = "bad project!" })
		}},
		{"missing policy file path", func(t *testing.T, f *proofTestFixture) string {
			return f.writeConfig(t, func(c *ProofConfig) { c.PolicyFile = "" })
		}},
		{"missing policy file", func(t *testing.T, f *proofTestFixture) string {
			_ = os.Remove(f.policyPath)
			return f.writeConfig(t, nil)
		}},
		{"policy project mismatch", func(t *testing.T, f *proofTestFixture) string {
			f.writePolicy(t, func(p *factory.OrderPolicy) { p.Project = "other" })
			return f.writeConfig(t, nil)
		}},
		{"missing public key file", func(t *testing.T, f *proofTestFixture) string {
			_ = os.Remove(f.publicKeyPath)
			return f.writeConfig(t, nil)
		}},
		{"invalid public key file", func(t *testing.T, f *proofTestFixture) string {
			writeOwnerFile(t, f.publicKeyPath, []byte("not a public key"))
			return f.writeConfig(t, nil)
		}},
		{"legacy-read policy rejected", func(t *testing.T, f *proofTestFixture) string {
			f.writePolicy(t, func(p *factory.OrderPolicy) {
				p.Approvals.ProofKeyMode = factory.ProofKeyModeLegacyRead
				p.Approvals.ProofKey = nil
			})
			return f.writeConfig(t, nil)
		}},
		{"unset proof key mode rejected", func(t *testing.T, f *proofTestFixture) string {
			f.writePolicy(t, func(p *factory.OrderPolicy) {
				p.Approvals.ProofKeyMode = ""
				p.Approvals.ProofKey = nil
			})
			return f.writeConfig(t, nil)
		}},
		{"invalid proof key mode rejected", func(t *testing.T, f *proofTestFixture) string {
			f.writePolicy(t, func(p *factory.OrderPolicy) { p.Approvals.ProofKeyMode = "read" })
			return f.writeConfig(t, nil)
		}},
		{"dedicated without proof key even with read key", func(t *testing.T, f *proofTestFixture) string {
			f.writePolicy(t, func(p *factory.OrderPolicy) { p.Approvals.ProofKey = nil })
			return f.writeConfig(t, nil)
		}},
		{"dedicated reusing read key", func(t *testing.T, f *proofTestFixture) string {
			f.writePolicy(t, func(p *factory.OrderPolicy) { p.Approvals.ProofKey = p.ReadPublicKey })
			return f.writeConfig(t, nil)
		}},
		{"mismatched proof key file", func(t *testing.T, f *proofTestFixture) string {
			otherPath, _ := writeGatewayKey(t, f.dir, "other-proof.key", 0x61)
			return f.writeConfig(t, func(c *ProofConfig) { c.ProofKeyFile = otherPath })
		}},
		{"malformed proof key file", func(t *testing.T, f *proofTestFixture) string {
			writeOwnerFile(t, f.proofKeyPath, []byte("not a key"))
			return f.writeConfig(t, nil)
		}},
		{"missing proof key file", func(t *testing.T, f *proofTestFixture) string {
			_ = os.Remove(f.proofKeyPath)
			return f.writeConfig(t, nil)
		}},
		{"missing journal root", func(t *testing.T, f *proofTestFixture) string {
			_ = os.RemoveAll(f.journalRoot)
			return f.writeConfig(t, nil)
		}},
		{"missing audit root", func(t *testing.T, f *proofTestFixture) string {
			_ = os.RemoveAll(f.auditRoot)
			return f.writeConfig(t, nil)
		}},
		{"shared journal and audit root", func(t *testing.T, f *proofTestFixture) string {
			return f.writeConfig(t, func(c *ProofConfig) { c.AuditRoot = c.JournalRoot })
		}},
		{"non-private journal root", func(t *testing.T, f *proofTestFixture) string {
			_ = os.Chmod(f.journalRoot, 0o755)
			return f.writeConfig(t, nil)
		}},
		{"relative journal root", func(t *testing.T, f *proofTestFixture) string {
			return f.writeConfig(t, func(c *ProofConfig) { c.JournalRoot = "journal" })
		}},
		{"relative socket", func(t *testing.T, f *proofTestFixture) string {
			return f.writeConfig(t, func(c *ProofConfig) { c.Socket = "proof.sock" })
		}},
		{"non-private socket directory", func(t *testing.T, f *proofTestFixture) string {
			_ = os.Chmod(f.socketDir, 0o755)
			return f.writeConfig(t, nil)
		}},
		{"existing socket path", func(t *testing.T, f *proofTestFixture) string {
			writeOwnerFile(t, f.socket, []byte("stale"))
			return f.writeConfig(t, nil)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newProofTestFixture(t)
			path := tc.mutate(t, f)
			if _, err := LoadProofConfig(path); err == nil {
				t.Fatalf("invalid proof config was accepted")
			} else if strings.Contains(err.Error(), "PRIVATE KEY") {
				t.Fatalf("proof config error leaked key material: %v", err)
			}
		})
	}
}

func TestProofServiceAllowAndDeny(t *testing.T) {
	f := newProofTestFixture(t)
	fixed := time.Date(2026, 12, 16, 1, 0, 0, 0, time.UTC)
	var logBuf bytes.Buffer
	running := startProofService(t, mustLoadProofConfig(t, f.writeConfig(t, nil)), func(svc *ProofService) {
		svc.now = func() time.Time { return fixed }
		svc.log = slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	})
	// A valid request returns one signature over the allow domain, verifiable
	// with the proof key and rejected by the read key.
	allow := f.proofRequest(fixed, nil)
	signature, err := sendProofRequest(t, running.socket, allow, true)
	if err != nil {
		t.Fatalf("send valid proof request: %v", err)
	}
	if len(signature) != ed25519.SignatureSize {
		t.Fatalf("proof service signature length = %d, want %d", len(signature), ed25519.SignatureSize)
	}
	message := append([]byte(factory.OrderProofAllowDomain), allow...)
	if !ed25519.Verify(f.proofPub, message, signature) {
		t.Fatal("proof key did not verify the allow signature")
	}
	if ed25519.Verify(f.readPub, message, signature) {
		t.Fatal("read key verified the proof acknowledgement")
	}
	if strings.Contains(logBuf.String(), "ana") || strings.Contains(logBuf.String(), "request.json") ||
		strings.Contains(logBuf.String(), string(allow[:20])) || strings.Contains(logBuf.String(), "PRIVATE KEY") {
		t.Fatalf("proof service logs leaked private content: %s", logBuf.String())
	}
	// Replaying the exact same nonce/request fails closed.
	replay, err := sendProofRequest(t, running.socket, allow, true)
	if err != nil {
		t.Fatalf("send replayed proof request: %v", err)
	}
	if len(replay) != 0 {
		t.Fatalf("replayed proof request returned %d bytes", len(replay))
	}
	// A fresh valid request still succeeds after the replay refusal.
	fresh := f.proofRequest(fixed, nil)
	if signature, err = sendProofRequest(t, running.socket, fresh, true); err != nil || len(signature) != ed25519.SignatureSize {
		t.Fatalf("fresh proof request = %d bytes, %v", len(signature), err)
	}

	otherDigest := "sha256:" + strings.Repeat("b", 64)
	cases := []struct {
		name   string
		mutate func(*proofRequest)
	}{
		{"wrong version", func(r *proofRequest) { r.Version = "esf.order-proof.v2" }},
		{"bad nonce", func(r *proofRequest) { r.Nonce = "xyz" }},
		{"expired deadline", func(r *proofRequest) { r.Deadline = fixed.Add(-time.Second) }},
		{"far future deadline", func(r *proofRequest) { r.Deadline = fixed.Add(20 * time.Second) }},
		{"wrong project", func(r *proofRequest) { r.Project = "other" }},
		{"wrong order", func(r *proofRequest) { r.Order = "other-order" }},
		{"wrong subject", func(r *proofRequest) { r.Subject = f.frozen.Digest }},
		{"wrong request digest", func(r *proofRequest) { r.Evidence["request.json"] = otherDigest }},
		{"wrong scope digest", func(r *proofRequest) { r.Evidence["scope.json"] = otherDigest }},
		{"missing evidence", func(r *proofRequest) { delete(r.Evidence, "request.json") }},
		{"extra evidence", func(r *proofRequest) { r.Evidence["candidate.json"] = otherDigest }},
		{"unknown person", func(r *proofRequest) { r.User = "unknown" }},
		{"wrong role", func(r *proofRequest) { r.Role = "owner" }},
		{"wrong tenant", func(r *proofRequest) { r.Tenant = "22222222-1234-4321-8123-123456789012" }},
		{"wrong teams", func(r *proofRequest) { r.Teams = "someone-else" }},
		{"wrong github", func(r *proofRequest) { r.GitHub = "someone-else" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := f.proofRequest(fixed, tc.mutate)
			response, err := sendProofRequest(t, running.socket, raw, true)
			if err != nil {
				t.Fatalf("send denied proof request: %v", err)
			}
			if len(response) != 0 {
				t.Fatalf("denied proof request returned %d bytes", len(response))
			}
		})
	}
	// Altered bytes (non-canonical spacing, unknown field, missing line end)
	// never produce a signature.
	altered := bytes.Replace(fresh, []byte(`"version":"esf.order-proof.v1"`), []byte(`"version": "esf.order-proof.v1"`), 1)
	response, err := sendProofRequest(t, running.socket, altered, true)
	if err != nil || len(response) != 0 {
		t.Fatalf("non-canonical proof request = %d bytes, %v", len(response), err)
	}
	unknownField := bytes.Replace(fresh, []byte(`{"version":`), []byte(`{"extra":0,"version":`), 1)
	response, err = sendProofRequest(t, running.socket, unknownField, true)
	if err != nil || len(response) != 0 {
		t.Fatalf("unknown-field proof request = %d bytes, %v", len(response), err)
	}
	unterminated := f.proofRequest(fixed, nil)
	response, err = sendProofRequest(t, running.socket, unterminated, false)
	if err != nil || len(response) != 0 {
		t.Fatalf("unterminated proof request = %d bytes, %v", len(response), err)
	}
}

func mustLoadProofConfig(t *testing.T, path string) *ProofConfig {
	t.Helper()
	cfg, err := LoadProofConfig(path)
	if err != nil {
		t.Fatalf("LoadProofConfig: %v", err)
	}
	return cfg
}

func TestProofServiceDeniesRevokedHeldAndUnavailableState(t *testing.T) {
	f := newProofTestFixture(t)
	fixed := time.Date(2026, 12, 16, 1, 0, 0, 0, time.UTC)
	var logBuf bytes.Buffer
	running := startProofService(t, mustLoadProofConfig(t, f.writeConfig(t, nil)), func(svc *ProofService) {
		svc.now = func() time.Time { return fixed }
		svc.log = slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	})
	// A fresh service succeeds before any state changes.
	if signature, err := sendProofRequest(t, running.socket, f.proofRequest(fixed, nil), true); err != nil || len(signature) != ed25519.SignatureSize {
		t.Fatalf("baseline proof request = %d bytes, %v\n%s", len(signature), err, logBuf.String())
	}
	// Revoking the role takes effect on the next request without a restart.
	f.writePolicy(t, func(p *factory.OrderPolicy) {
		person := p.Approvals.People["ana"]
		person.Roles = []string{"requester"}
		p.Approvals.People["ana"] = person
	})
	desk, err := factory.OpenV2ProofDesk(f.readerConfig())
	if err != nil {
		t.Fatal(err)
	}
	revokedSubject, subjectErr := desk.V2ProofSubjects(f.orderID)
	if subjectErr != nil || len(revokedSubject) != 1 {
		revokedSubject = []string{f.subject}
	}
	revoked := f.proofRequest(fixed, func(r *proofRequest) { r.Subject = revokedSubject[0] })
	if signature, err := sendProofRequest(t, running.socket, revoked, true); err != nil || len(signature) != 0 {
		t.Fatalf("revoked role proof request = %d bytes, %v", len(signature), err)
	}
	// Restore the role and hold the order: the scope subject is no longer
	// current and proof is denied.
	f.writePolicy(t, nil)
	f.writeJournal(t, func(o *factory.V2Order, _ *factory.V2ProposalState) { o.Hold = "operator hold" })
	if signature, err := sendProofRequest(t, running.socket, f.proofRequest(fixed, nil), true); err != nil || len(signature) != 0 {
		t.Fatalf("held order proof request = %d bytes, %v", len(signature), err)
	}
	f.writeJournal(t, nil)
	if signature, err := sendProofRequest(t, running.socket, f.proofRequest(fixed, nil), true); err != nil || len(signature) != ed25519.SignatureSize {
		t.Fatalf("restored order proof request = %d bytes, %v\n%s", len(signature), err, logBuf.String())
	}
	// A mismatched candidate digest in the journal is denied.
	candidatePub := "sha256:" + strings.Repeat("c", 64)
	f.writeJournal(t, func(o *factory.V2Order, p *factory.V2ProposalState) {
		o.Generation = 1
		_ = o.PutUnit("candidate", factory.V2CandidateRef{Digest: candidatePub, Generation: 1})
	})
	desk, err = factory.OpenV2ProofDesk(f.readerConfig())
	if err != nil {
		t.Fatal(err)
	}
	candidateSubjects, subjectErr := desk.V2ProofSubjects(f.orderID)
	if subjectErr != nil || len(candidateSubjects) != 1 {
		t.Fatalf("candidate subjects = %v, %v", candidateSubjects, subjectErr)
	}
	candidateRequest := f.proofRequest(fixed, func(r *proofRequest) {
		r.Subject = candidateSubjects[0]
		r.Evidence["candidate.json"] = "sha256:" + strings.Repeat("d", 64)
	})
	if signature, err := sendProofRequest(t, running.socket, candidateRequest, true); err != nil || len(signature) != 0 {
		t.Fatalf("mismatched candidate proof request = %d bytes, %v", len(signature), err)
	}
	f.writeJournal(t, nil)
	// An unavailable journal or policy fails closed on the next request.
	journalDir := filepath.Join(f.journalRoot, f.orderID)
	auditDir := filepath.Join(f.auditRoot, f.orderID)
	if err = os.Rename(journalDir, journalDir+".away"); err != nil {
		t.Fatal(err)
	}
	if err = os.Rename(auditDir, auditDir+".away"); err != nil {
		t.Fatal(err)
	}
	if signature, err := sendProofRequest(t, running.socket, f.proofRequest(fixed, nil), true); err != nil || len(signature) != 0 {
		t.Fatalf("missing journal proof request = %d bytes, %v", len(signature), err)
	}
	if err = os.Rename(journalDir+".away", journalDir); err != nil {
		t.Fatal(err)
	}
	if err = os.Rename(auditDir+".away", auditDir); err != nil {
		t.Fatal(err)
	}
	policyPath := f.policyPath + ".away"
	if err = os.Rename(f.policyPath, policyPath); err != nil {
		t.Fatal(err)
	}
	if signature, err := sendProofRequest(t, running.socket, f.proofRequest(fixed, nil), true); err != nil || len(signature) != 0 {
		t.Fatalf("missing policy proof request = %d bytes, %v", len(signature), err)
	}
	if err = os.Rename(policyPath, f.policyPath); err != nil {
		t.Fatal(err)
	}
	// The service is not a writer: every journal and audit file is unchanged.
	if signature, err := sendProofRequest(t, running.socket, f.proofRequest(fixed, nil), true); err != nil || len(signature) != ed25519.SignatureSize {
		t.Fatalf("proof request after restore = %d bytes, %v", len(signature), err)
	}
	before := snapshotTree(t, f.journalRoot, f.auditRoot)
	if signature, err := sendProofRequest(t, running.socket, f.proofRequest(fixed, nil), true); err != nil || len(signature) != ed25519.SignatureSize {
		t.Fatalf("read-only proof request = %d bytes, %v", len(signature), err)
	}
	after := snapshotTree(t, f.journalRoot, f.auditRoot)
	if len(before) != len(after) {
		t.Fatalf("proof service changed journal files: before=%v after=%v", keysOf(before), keysOf(after))
	}
	for path, digest := range before {
		if after[path] != digest {
			t.Fatalf("proof service modified %s", path)
		}
	}
}

func snapshotTree(t *testing.T, roots ...string) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, root := range roots {
		err := filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if entry.IsDir() {
				return nil
			}
			data, readErr := os.ReadFile(path)
			if readErr != nil {
				return readErr
			}
			out[path] = proofDigest(data)
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return out
}

func keysOf(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for key := range m {
		out = append(out, key)
	}
	slices.Sort(out)
	return out
}

func TestProofServiceRefusesPeerAndInsecureSocket(t *testing.T) {
	f := newProofTestFixture(t)
	fixed := time.Date(2026, 12, 16, 1, 0, 0, 0, time.UTC)
	var allowSame atomic.Bool
	cfg := mustLoadProofConfig(t, f.writeConfig(t, nil))
	running := startProofService(t, cfg, func(svc *ProofService) {
		svc.now = func() time.Time { return fixed }
		svc.peerResolver = func(net.Conn) (PeerIdentity, error) {
			if allowSame.Load() {
				return PeerIdentity{UID: uint32(os.Geteuid()), GID: uint32(os.Getgid())}, nil
			}
			return PeerIdentity{UID: uint32(os.Geteuid()) + 1, GID: uint32(os.Getgid())}, nil
		}
	})
	info, err := os.Lstat(running.socket)
	if err != nil || info.Mode()&os.ModeSocket == 0 || info.Mode().Perm()&0077 != 0 {
		t.Fatalf("proof socket mode = %v, %v", info, err)
	}
	if signature, _ := sendProofRequest(t, running.socket, f.proofRequest(fixed, nil), true); len(signature) != 0 {
		t.Fatalf("unrelated peer proof request returned %d bytes", len(signature))
	}
	allowSame.Store(true)
	if signature, err := sendProofRequest(t, running.socket, f.proofRequest(fixed, nil), true); err != nil || len(signature) != ed25519.SignatureSize {
		t.Fatalf("same-user peer proof request = %d bytes, %v", len(signature), err)
	}
	// An insecure socket directory is refused at startup, after the config was
	// already loaded and accepted.
	insecure := newProofTestFixture(t)
	insecureCfg := mustLoadProofConfig(t, insecure.writeConfig(t, nil))
	if err = os.Chmod(insecure.socketDir, 0o755); err != nil {
		t.Fatal(err)
	}
	insecureSvc, err := NewProofService(insecureCfg)
	if err != nil {
		t.Fatal(err)
	}
	if err = insecureSvc.ServeReady(context.Background(), nil); err == nil {
		t.Fatal("proof service served from an insecure socket directory")
	}
	if _, statErr := os.Lstat(insecure.socket); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("insecure proof socket was created: %v", statErr)
	}
}

func TestProofServiceSeparatesProofAndConsoleReadKeys(t *testing.T) {
	s := newGatewayTestSetup(t)
	gatewayCfg := s.load(t, nil)
	gateway, err := NewGateway(gatewayCfg)
	if err != nil {
		t.Fatal(err)
	}
	keys := gateway.PublicKeys()
	// The console read assertion verifies only with the gateway read key.
	fixed := time.Now().UTC()
	assertion := chat.OrderReadAssertion{
		Version: chat.OrderReadVersion, Purpose: chat.OrderPurposeInspect,
		Project: "power", TenantID: testGatewayTenant, Person: "ana",
		TeamsUserID: "teams-ana", ConversationID: "conv-1", Role: "reader",
		Order: "meter", Revision: 1, Generation: 1,
		Head:     "sha256:" + strings.Repeat("a", 64),
		IssuedAt: fixed, ExpiresAt: fixed.Add(2 * time.Minute),
	}
	if err = gateway.SignReadAssertion(&assertion); err != nil {
		t.Fatalf("SignReadAssertion: %v", err)
	}
	readKeys := chat.OrderPurposeKeys{chat.OrderPurposeInspect: keys.Read}
	if err = chat.VerifyOrderReadAssertion(assertion, readKeys, "power", testGatewayTenant, fixed.Add(time.Second), chat.DefaultReplayWindow); err != nil {
		t.Fatalf("read key did not verify the console assertion: %v", err)
	}
	f := newProofTestFixture(t)
	if keys.Read.Equal(f.proofPub) || f.readPub.Equal(f.proofPub) {
		t.Fatal("proof key equals the console read key")
	}
	fakeProofKeys := chat.OrderPurposeKeys{chat.OrderPurposeInspect: f.proofPub}
	if err = chat.VerifyOrderReadAssertion(assertion, fakeProofKeys, "power", testGatewayTenant, fixed.Add(time.Second), chat.DefaultReplayWindow); !errors.Is(err, chat.ErrInvalidSignature) {
		t.Fatalf("proof key verified a console read assertion: %v", err)
	}
}

// Ensure the gateway fixture and production insertion key paths stay
// independent: the gateway config never names a proof key or proof key file.
func TestGatewayConfigHasNoProofKey(t *testing.T) {
	s := newGatewayTestSetup(t)
	cfgPath := s.writeConfig(t, nil)
	data, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"proof_key", "proof_key_file", "PRIVATE KEY"} {
		if strings.Contains(string(data), forbidden) {
			t.Fatalf("gateway config contains proof material marker %q", forbidden)
		}
	}
	// The gateway config refuses a proof key field instead of silently
	// accepting material the gateway must never hold.
	var fields map[string]any
	if err = json.Unmarshal(data, &fields); err != nil {
		t.Fatal(err)
	}
	fields["proof_key_file"] = "/etc/esf/proof.key"
	raw, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	writeOwnerFile(t, cfgPath, raw)
	if _, err = LoadConfig(cfgPath); err == nil {
		t.Fatal("gateway config accepted a proof key field")
	}
}
