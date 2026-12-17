package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mitkox/esf/internal/factory"
	"github.com/mitkox/esf/internal/operator"
)

func TestOrderGatewayTrialCommandsAttachedAndRefuseBadInput(t *testing.T) {
	root := rootCommand()
	for _, path := range [][]string{
		{"order", "gateway", "trial"},
		{"order", "gateway", "trial", "begin"},
		{"order", "gateway", "trial", "end"},
		{"order", "gateway", "trial", "relay"},
	} {
		cmd, _, err := root.Find(path)
		if err != nil || cmd.Name() != path[len(path)-1] || cmd.Hidden {
			t.Fatalf("command %v is missing or hidden: %v", path, err)
		}
	}
	begin, _, _ := root.Find([]string{"order", "gateway", "trial", "begin"})
	for _, flag := range []string{"socket", "assignment", "candidate", "request-id"} {
		if begin.Flags().Lookup(flag) == nil {
			t.Fatalf("trial begin missing --%s", flag)
		}
	}
	end, _, _ := root.Find([]string{"order", "gateway", "trial", "end"})
	for _, flag := range []string{"socket", "session", "request-id"} {
		if end.Flags().Lookup(flag) == nil {
			t.Fatalf("trial end missing --%s", flag)
		}
	}
	if begin.Args(begin, nil) == nil || begin.Args(begin, []string{"a", "b"}) == nil || begin.Args(begin, []string{"v2-order-1"}) != nil {
		t.Fatal("trial begin must require exactly one ORDER")
	}
	if end.Args(end, nil) == nil || end.Args(end, []string{"a", "b"}) == nil || end.Args(end, []string{"v2-order-1"}) != nil {
		t.Fatal("trial end must require exactly one ORDER")
	}
	output, err := executeFactoryCommand(t, "order", "gateway", "trial", "begin", "v2-order-1")
	if err == nil || orderExitCode(err) != orderExitRefused {
		t.Fatalf("trial begin without socket = %v (exit %d)\n%s", err, orderExitCode(err), output)
	}
	output, err = executeFactoryCommand(t, "order", "gateway", "trial", "end", "v2-order-1")
	if err == nil || orderExitCode(err) != orderExitRefused {
		t.Fatalf("trial end without socket = %v (exit %d)\n%s", err, orderExitCode(err), output)
	}
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(dir, "missing.json")
	output, err = executeFactoryCommand(t, "order", "gateway", "trial", "relay", missing)
	if err == nil || orderExitCode(err) != orderExitRefused {
		t.Fatalf("trial relay with missing config = %v (exit %d)\n%s", err, orderExitCode(err), output)
	}
	bad := filepath.Join(dir, "relay.json")
	if err = os.WriteFile(bad, []byte(`{"project":"power","journal_private_key":"secret"}`), 0600); err != nil {
		t.Fatal(err)
	}
	output, err = executeFactoryCommand(t, "order", "gateway", "trial", "relay", bad)
	if err == nil || orderExitCode(err) != orderExitRefused {
		t.Fatalf("trial relay with invalid config = %v (exit %d)\n%s", err, orderExitCode(err), output)
	}
	if strings.Contains(output, "secret") || strings.Contains(output, "PRIVATE KEY") {
		t.Fatalf("trial relay refusal leaked config content:\n%s", output)
	}
	if err = os.Chmod(bad, 0644); err != nil {
		t.Fatal(err)
	}
	output, err = executeFactoryCommand(t, "order", "gateway", "trial", "relay", bad)
	if err == nil || orderExitCode(err) != orderExitRefused {
		t.Fatalf("trial relay with world-readable config = %v (exit %d)\n%s", err, orderExitCode(err), output)
	}
	var help strings.Builder
	root = rootCommand()
	root.SetOut(&help)
	root.SetErr(io.Discard)
	root.SetArgs([]string{"order", "gateway", "trial", "--help"})
	if err = root.Execute(); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"begin", "end", "relay"} {
		if !strings.Contains(help.String(), want) {
			t.Fatalf("trial help does not advertise %s:\n%s", want, help.String())
		}
	}
}

func trialCLIDigest(data string) string {
	sum := sha256.Sum256([]byte(data))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func writeTrialCLIPrivateKey(t *testing.T, path string, seed byte) ed25519.PrivateKey {
	t.Helper()
	private := ed25519.NewKeyFromSeed(append([]byte(nil), bytesRepeat(seed, ed25519.SeedSize)...))
	der, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	return private
}

func bytesRepeat(b byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = b
	}
	return out
}

func startTrialCLICoordinator(t *testing.T, dir string, private ed25519.PrivateKey) (string, string, func()) {
	t.Helper()
	coordDir := filepath.Join(dir, "coord")
	if err := os.MkdirAll(coordDir, 0700); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(coordDir, "trial.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Chmod(socket, 0600); err != nil {
		t.Fatal(err)
	}
	pubPath := filepath.Join(coordDir, "coordinator.pem")
	pub := private.Public().(ed25519.PublicKey)
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(pubPath, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var head [4]byte
				if _, err := io.ReadFull(conn, head[:]); err != nil {
					return
				}
				size := binary.BigEndian.Uint32(head[:])
				if size == 0 || size > 1<<20 {
					return
				}
				raw := make([]byte, size)
				if _, err := io.ReadFull(conn, raw); err != nil {
					return
				}
				var req factory.V2TrialRPCRequest
				if err := json.Unmarshal(raw, &req); err != nil {
					return
				}
				response := factory.V2TrialRPCResponse{Version: factory.V2TrialRPCSchema}
				now := time.Now().UTC()
				switch req.Operation {
				case factory.V2TrialRPCOpBegin:
					if req.Action == nil || req.Action.Purpose != factory.V2TrialPurposeBegin {
						response.Error = "malformed"
						break
					}
					session := "trial-cli-session-1"
					ticketDigest := trialCLIDigest("cli-ticket")
					packageDigest := trialCLIDigest("cli-package")
					instructionsDigest := trialCLIDigest("cli-instructions")
					evidenceDigest := trialCLIDigest("cli-evidence")
					candidateDigest := trialCLIDigest("cli-candidate")
					relay := "127.0.0.1:19443"
					grant := factory.V2TrialGrant{
						Version: factory.V2TrialSchema, Project: "power", Order: req.Action.Order, Session: session,
						Assignment: req.Action.Assignment, Generation: 1, Principal: req.Action.Person,
						Role: factory.V2TrialRole, PackageDigest: packageDigest, InstructionsDigest: instructionsDigest,
						EvidenceDigest: evidenceDigest, Guests: []string{"guest-cli"}, Fixtures: []string{"fixture-page"},
						Relay: relay, Origin: "https://trial.example", IssuedAt: now, ExpiresAt: now.Add(5 * time.Minute),
						AbsoluteDeadline: now.Add(10 * time.Minute), IdleSeconds: 30, TicketDigest: ticketDigest,
					}
					if err := factory.SignV2TrialGrant(&grant, private); err != nil {
						response.Error = err.Error()
						break
					}
					assertion := factory.V2TrialViewerAssertion{
						Schema: factory.V2TrialViewerAssertionSchema, Project: "power", Order: req.Action.Order,
						Session: session, Assignment: req.Action.Assignment, Reviewer: req.Action.Person,
						Role: "reviewer", CandidateDigest: candidateDigest, Generation: 1,
						PackageDigest: packageDigest, InstructionsDigest: instructionsDigest, EvidenceDigest: evidenceDigest,
						Relay: relay, Origin: "https://trial.example", IssuedAt: now, ExpiresAt: now.Add(5 * time.Minute),
					}
					if err := factory.SignV2TrialViewerAssertion(&assertion, private); err != nil {
						response.Error = err.Error()
						break
					}
					response.OK = true
					response.Begin = &factory.V2TrialBeginResult{
						Schema: factory.V2TrialJobSchema, Project: "power", Order: req.Action.Order, Session: session,
						Assignment: req.Action.Assignment, Reviewer: req.Action.Person, Role: "reviewer",
						CandidateDigest: candidateDigest, Generation: 1, PackageDigest: packageDigest,
						InstructionsDigest: instructionsDigest, EvidenceDigest: evidenceDigest, Relay: relay,
						Origin: "https://trial.example", JobID: "trial-job-cli", ManifestDigest: trialCLIDigest("cli-manifest"),
						Grant: grant, ViewerAssertion: assertion, IssuedAt: now, ExpiresAt: now.Add(5 * time.Minute),
						AbsoluteDeadline: now.Add(10 * time.Minute),
					}
				case factory.V2TrialRPCOpEnd:
					if req.Action == nil || req.Action.Purpose != factory.V2TrialPurposeEnd ||
						req.Action.Session != "trial-cli-session-1" || req.Action.Person != "ana" {
						response.Error = "refused"
						break
					}
					response.OK = true
					response.Lease = &factory.V2TrialLease{
						Schema: "esf/order/trial/state/v2", Order: req.Action.Order, Session: req.Action.Session,
						Assignment: "trial-ana", Reviewer: "ana", Role: "reviewer", State: "closed",
						EndRequestedAt: now, IssuedAt: now, Updated: now,
					}
				default:
					response.Error = "unsupported"
				}
				_ = ctx
				out, _ := json.Marshal(response)
				var outHead [4]byte
				binary.BigEndian.PutUint32(outHead[:], uint32(len(out)))
				_, _ = conn.Write(outHead[:])
				_, _ = conn.Write(out)
			}(conn)
		}
	}()
	cleanup := func() {
		cancel()
		_ = listener.Close()
	}
	t.Cleanup(cleanup)
	return socket, pubPath, cleanup
}

func TestOrderGatewayTrialCLIBeginAndEnd(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "esf-trial-cli-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	real, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Chmod(real, 0700); err != nil {
		t.Fatal(err)
	}
	socketDir := filepath.Join(real, "sock")
	if err = os.MkdirAll(socketDir, 0700); err != nil {
		t.Fatal(err)
	}
	gatewaySocket := filepath.Join(socketDir, "operator.sock")
	decisionKey := writeTrialCLIPrivateKey(t, filepath.Join(real, "decision.key"), 0x42)
	_ = decisionKey
	intakeKey := filepath.Join(real, "intake.key")
	writeTrialCLIPrivateKey(t, intakeKey, 0x41)
	readKey := filepath.Join(real, "read.key")
	writeTrialCLIPrivateKey(t, readKey, 0x43)
	coordKey := writeTrialCLIPrivateKey(t, filepath.Join(real, "coordinator.key"), 0x55)
	bearerPath := filepath.Join(real, "bearer")
	if err = os.WriteFile(bearerPath, []byte("cli-trial-bearer-0123456789abcdef\n"), 0600); err != nil {
		t.Fatal(err)
	}
	registryPath := filepath.Join(real, "registry.json")
	registry, err := json.Marshal(operator.OperatorRegistry{
		Schema: "esf/operator/registry/v1",
		Principals: []operator.OperatorPrincipal{{
			UID: uint32(os.Geteuid()), Person: "ana", Project: "power", Roles: []string{"reviewer", "reader"},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(registryPath, registry, 0600); err != nil {
		t.Fatal(err)
	}
	coordSocket, pubPath, _ := startTrialCLICoordinator(t, real, coordKey)
	cfg := operator.Config{
		Project: "power", ConsoleURL: "http://127.0.0.1:9", ConsoleBearerFile: bearerPath,
		ListenAddress: "127.0.0.1:0", Socket: gatewaySocket, OperatorGID: uint32(os.Getgid()),
		OperatorRegistryFile: registryPath, CoordinatorSocket: filepath.Join(real, "missing-command.sock"),
		IntakeKeyFile: intakeKey, DecisionKeyFile: filepath.Join(real, "decision.key"), ReadKeyFile: readKey,
		TrialSocket: coordSocket, CoordinatorPublicKeyFile: pubPath,
	}
	cfgPath := filepath.Join(real, "gateway.json")
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(cfgPath, raw, 0600); err != nil {
		t.Fatal(err)
	}
	loaded, err := operator.LoadConfig(cfgPath)
	if err != nil {
		t.Fatalf("load gateway config: %v", err)
	}
	gateway, err := operator.NewGateway(loaded)
	if err != nil {
		t.Fatalf("new gateway: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- gateway.Serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("gateway did not stop")
		}
	})
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, statErr := os.Lstat(gatewaySocket); statErr == nil && gateway.HTTPAddress() != "" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("gateway did not start")
		}
		time.Sleep(5 * time.Millisecond)
	}
	output, err := executeFactoryCommand(t, "order", "gateway", "trial", "begin", "v2-order-1",
		"--socket", gatewaySocket, "--assignment", "trial-ana", "--request-id", "cli-trial-begin-1")
	if err != nil {
		t.Fatalf("trial begin CLI: %v\n%s", err, output)
	}
	var begin operator.TrialBeginResult
	if err = json.Unmarshal([]byte(output), &begin); err != nil {
		t.Fatalf("trial begin output is not JSON: %v\n%s", err, output)
	}
	if begin.Reviewer != "ana" || begin.Assignment != "trial-ana" || begin.Order != "v2-order-1" ||
		begin.Session != "trial-cli-session-1" || !strings.Contains(begin.ViewerURL, "/gateway/trial/viewer?ticket=") ||
		begin.Grant.Session != begin.Session || begin.ViewerAssertion.Reviewer != "ana" {
		t.Fatalf("trial begin CLI result = %+v", begin)
	}
	for _, secret := range []string{"PRIVATE KEY", "cli-trial-bearer", "coordinator.key"} {
		if strings.Contains(output, secret) {
			t.Fatalf("trial begin CLI leaked %q:\n%s", secret, output)
		}
	}
	output, err = executeFactoryCommand(t, "order", "gateway", "trial", "end", "v2-order-1",
		"--socket", gatewaySocket, "--session", "trial-cli-session-1", "--request-id", "cli-trial-end-1")
	if err != nil {
		t.Fatalf("trial end CLI: %v\n%s", err, output)
	}
	var ended operator.TrialEndResult
	if err = json.Unmarshal([]byte(output), &ended); err != nil {
		t.Fatalf("trial end output is not JSON: %v\n%s", err, output)
	}
	if ended.Reviewer != "ana" || ended.Session != "trial-cli-session-1" || ended.Order != "v2-order-1" ||
		ended.EndRequestedAt.IsZero() {
		t.Fatalf("trial end CLI result = %+v", ended)
	}
}
