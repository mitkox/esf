package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mitkox/esf/internal/factory"
	"github.com/mitkox/esf/internal/sandbox"
)

const testPolicy = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

func testKey(t *testing.T, dir string, mode os.FileMode) (string, ed25519.PublicKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	raw := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	path := filepath.Join(dir, "observer-key.pem")
	if err := os.WriteFile(path, raw, mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	return path, pub
}

func observerDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "obs-")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func startTestObserver(t *testing.T, packet bool, audit string) (*observer, config, ed25519.PublicKey) {
	t.Helper()
	dir := observerDir(t)
	keyPath, pub := testKey(t, dir, 0600)
	sock := filepath.Join(dir, "observer.sock")
	cfg := config{
		SocketPath: sock, KeyFile: keyPath, PolicyDigest: testPolicy,
		ControlAddr: "127.0.0.1:0", SpentMicros: 17, AuditLog: audit, PacketObserve: packet,
	}
	srv, err := startObserver(cfg)
	if err != nil {
		t.Fatalf("startObserver: %v", err)
	}
	t.Cleanup(srv.shutdown)
	return srv, cfg, pub
}

func TestMeterLookupAndVerify(t *testing.T) {
	dir := observerDir(t)
	auditPath := filepath.Join(dir, "audit.jsonl")
	srv, cfg, pub := startTestObserver(t, false, auditPath)
	_ = srv
	rt := factory.OrderRuntime{
		SocketPath: cfg.SocketPath, ObserverKey: pub, PolicyDigest: testPolicy,
		TimeoutSeconds: 5, Model: "private-model-name",
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	const token = "private-lease-token"
	usage, err := rt.Meter(ctx, "cube-1", token, "private-model-name", 50, func(context.Context) error { return nil })
	if err != nil {
		t.Fatalf("Meter: %v", err)
	}
	if usage.Reservation.Report.Cost != "reserved" || usage.Reservation.Report.Integrity != "armed" ||
		usage.Reservation.Report.Behavior != "armed" || usage.Reservation.Report.ReservedMicros != 50 ||
		usage.Reservation.Report.SpentMicros != 0 || usage.Reservation.Report.Request.Reservation != "" {
		t.Fatalf("reservation report: %+v", usage.Reservation.Report)
	}
	if usage.Completion.Report.Cost != "reconciled" || usage.Completion.Report.Integrity != "pass" ||
		usage.Completion.Report.Behavior != "pass" || usage.Completion.Report.SpentMicros != 17 ||
		usage.Completion.Report.ReservedMicros != 50 || usage.Completion.Report.Request.Reservation == "" {
		t.Fatalf("completion report: %+v", usage.Completion.Report)
	}
	if err := rt.VerifyUsage(usage, "cube-1", token, "private-model-name", 50); err != nil {
		t.Fatalf("VerifyUsage: %v", err)
	}
	tampered := usage
	tampered.Completion.Report.SpentMicros = 16
	if err := rt.VerifyUsage(tampered, "cube-1", token, "private-model-name", 50); err == nil {
		t.Fatal("tampered usage verified")
	}
	recovered, err := rt.LookupUsage(ctx, "cube-1", token, "private-model-name", 50)
	if err != nil {
		t.Fatalf("LookupUsage: %v", err)
	}
	if recovered.Completion.Report.SpentMicros != 17 ||
		recovered.Reservation.Report.Request.Nonce != usage.Reservation.Report.Request.Nonce ||
		recovered.Completion.Report.Request.Nonce == recovered.Reservation.Report.Request.Nonce {
		t.Fatalf("wrong recovered usage: %+v", recovered)
	}
	if err := rt.VerifyUsage(recovered, "cube-1", token, "private-model-name", 50); err != nil {
		t.Fatalf("VerifyUsage(recovered): %v", err)
	}
	if _, err := rt.LookupUsage(ctx, "cube-1", "other-token", "private-model-name", 50); err == nil || !strings.Contains(err.Error(), "no final measurement") {
		t.Fatalf("unknown lookup error: %v", err)
	}
	if _, err := rt.LookupUsage(ctx, "cube-1", token, "private-model-name", 51); err == nil {
		t.Fatal("lookup accepted another limit")
	}
	// A second run with a smaller limit caps the configured spend at the limit.
	small, err := rt.Meter(ctx, "cube-2", "token-2", "private-model-name", 10, func(context.Context) error { return nil })
	if err != nil {
		t.Fatalf("small Meter: %v", err)
	}
	if small.Completion.Report.SpentMicros != 10 || small.Reservation.Report.ReservedMicros != 10 {
		t.Fatalf("cap failed: %+v", small.Completion.Report)
	}
	if err := rt.VerifyUsage(small, "cube-2", "token-2", "private-model-name", 10); err != nil {
		t.Fatalf("VerifyUsage(small): %v", err)
	}
	// A repeat reservation for the same lease binding is refused.
	if _, err := rt.Meter(ctx, "cube-1", token, "private-model-name", 50, func(context.Context) error { return nil }); err == nil {
		t.Fatal("duplicate lease accepted")
	}
	srv.shutdown()
	audit, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(audit) == 0 || len(audit) > 64<<10 {
		t.Fatalf("unexpected audit log size %d", len(audit))
	}
	text := string(audit)
	for _, secret := range []string{token, "private-model-name", "cube-1", testPolicy} {
		if strings.Contains(text, secret) {
			t.Fatalf("audit log leaked %q", secret)
		}
	}
	if !strings.Contains(text, `"meters_completed":2`) || !strings.Contains(text, `"lookups_found":1`) {
		t.Fatalf("audit log missing bounded counts: %s", text)
	}
}

func TestIsolationWithOrderIsolation(t *testing.T) {
	srv, cfg, pub := startTestObserver(t, false, "")
	controlAddr := srv.ControlAddr()
	gate := factory.OrderIsolation{
		UID: 1000, PublicKey: pub, SocketPath: cfg.SocketPath,
		ControlURL: "https://127.0.0.1/health",
	}
	fake := sandbox.NewFake()
	fake.ExecuteFunc = func(cmd sandbox.Command) (sandbox.Execution, error) {
		if len(cmd.Argv) == 2 && cmd.Argv[0] == "id" && cmd.Argv[1] == "-u" {
			return sandbox.Execution{Stdout: "1000\n"}, nil
		}
		if len(cmd.Argv) == 0 || cmd.Argv[0] != "curl" {
			return sandbox.Execution{}, fmt.Errorf("unexpected command")
		}
		port := 0
		for i := range cmd.Argv {
			if cmd.Argv[i] == "--local-port" && i+1 < len(cmd.Argv) {
				fmt.Sscanf(cmd.Argv[i+1], "%d", &port)
			}
		}
		url := cmd.Argv[len(cmd.Argv)-1]
		switch url {
		case gate.ControlURL:
			status, err := headObservedControl(controlAddr, port)
			if err != nil {
				return sandbox.Execution{}, err
			}
			return sandbox.Execution{Stdout: fmt.Sprintf("%d 1", status)}, nil
		case factory.DefaultEgressCanaryURL, factory.DefaultMetadataProbeURL:
			time.Sleep(200 * time.Millisecond)
			return sandbox.Execution{ExitCode: 7, Stdout: "000 0"}, nil
		default:
			return sandbox.Execution{}, fmt.Errorf("unexpected target URL %q", url)
		}
	}
	sb, err := fake.Create(t.Context(), sandbox.Spec{})
	if err != nil {
		t.Fatal(err)
	}
	record, err := gate.Measure(t.Context(), sb, testPolicy)
	if err != nil {
		t.Fatalf("OrderIsolation.Measure: %v", err)
	}
	if record.Report.Version != "esf.order-isolation.v1" || record.Report.CubeID != sb.ID() ||
		record.Report.PolicyDigest != testPolicy || len(record.Report.Observations) != 3 {
		t.Fatalf("unexpected isolation report: %+v", record.Report)
	}
	want := []string{"allow", "deny", "deny"}
	for i, obs := range record.Report.Observations {
		if obs.Verdict != want[i] {
			t.Fatalf("observation %d verdict %q, want %q", i, obs.Verdict, want[i])
		}
		if obs.At.Before(record.Guest[i].StartedAt) || obs.At.After(record.Guest[i].FinishedAt) {
			t.Fatalf("observation %d timestamp %v outside guest window [%v, %v]", i, obs.At, record.Guest[i].StartedAt, record.Guest[i].FinishedAt)
		}
	}
}

func headObservedControl(addr string, sourcePort int) (int, error) {
	try := func(local bool) (int, error) {
		tr := &http.Transport{Proxy: nil, DisableKeepAlives: true}
		if local {
			tr.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
				d := net.Dialer{Timeout: 2 * time.Second, LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: sourcePort}}
				return d.DialContext(ctx, network, address)
			}
		}
		defer tr.CloseIdleConnections()
		client := &http.Client{Transport: tr, Timeout: 3 * time.Second}
		req, err := http.NewRequest(http.MethodHead, "http://"+addr+"/health", nil)
		if err != nil {
			return 0, err
		}
		req.Host = "127.0.0.1"
		resp, err := client.Do(req)
		if err != nil {
			return 0, err
		}
		defer resp.Body.Close()
		return resp.StatusCode, nil
	}
	status, err := try(true)
	if err != nil && sourcePort > 0 {
		return try(false)
	}
	return status, err
}

func TestObserverConfigAndSocketSafety(t *testing.T) {
	dir := observerDir(t)
	keyPath, _ := testKey(t, dir, 0600)
	sock := filepath.Join(dir, "observer.sock")
	base := config{SocketPath: sock, KeyFile: keyPath, PolicyDigest: testPolicy, ControlAddr: "127.0.0.1:0", SpentMicros: 17, PacketObserve: false}

	bad := func(name string, mutate func(*config)) {
		t.Run(name, func(t *testing.T) {
			cfg := base
			mutate(&cfg)
			if srv, err := startObserver(cfg); err == nil {
				srv.shutdown()
				t.Fatal("invalid config accepted")
			}
		})
	}
	bad("policy", func(c *config) { c.PolicyDigest = "sha256:bad" })
	bad("spend", func(c *config) { c.SpentMicros = 0 })
	looseKey := filepath.Join(dir, "loose.pem")
	if err := os.WriteFile(looseKey, []byte("x"), 0644); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(looseKey, 0644)
	bad("loose key", func(c *config) { c.KeyFile = looseKey })
	linkKey := filepath.Join(dir, "link.pem")
	if err := os.Symlink(keyPath, linkKey); err != nil {
		t.Fatal(err)
	}
	bad("symlink key", func(c *config) { c.KeyFile = linkKey })
	looseDir := filepath.Join(dir, "loose")
	if err := os.Mkdir(looseDir, 0755); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(looseDir, 0755)
	bad("loose socket dir", func(c *config) { c.SocketPath = filepath.Join(looseDir, "s.sock") })

	// A stale owner-only socket is removed and replaced.
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	ln.(*net.UnixListener).SetUnlinkOnClose(false)
	if err := os.Chmod(sock, 0600); err != nil {
		t.Fatal(err)
	}
	_ = ln.Close()
	srv, err := startObserver(base)
	if err != nil {
		t.Fatalf("failed to replace stale socket: %v", err)
	}
	if fi, err := os.Lstat(sock); err != nil || fi.Mode().Perm() != 0600 {
		t.Fatalf("socket permissions: %v, %v", fi, err)
	}
	// A second observer must refuse the live socket.
	if srv2, err := startObserver(base); err == nil {
		srv2.shutdown()
		t.Fatal("second observer started on live socket")
	}
	// Unknown protocol is closed without a reply.
	conn, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = conn.Write([]byte(`{"version":"unknown"}` + "\n"))
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 16)
	if n, err := conn.Read(buf); err == nil || n != 0 {
		t.Fatalf("malformed request answered: n=%d err=%v", n, err)
	}
	_ = conn.Close()
	srv.shutdown()
	if _, err := os.Lstat(sock); !os.IsNotExist(err) {
		t.Fatalf("socket not removed on shutdown: %v", err)
	}
}

func TestParseSYN(t *testing.T) {
	pkt := []byte{
		0x45, 0x00, 0x00, 0x28, 0, 0, 0, 0, 64, 6, 0, 0,
		192, 168, 1, 10, 169, 254, 169, 254,
		0xc0, 0x00, 0x00, 0x50, 0, 0, 0, 0, 0, 0, 0, 0, 0x50, 0x02, 0x72, 0x10, 0, 0, 0, 0,
	}
	ev, ok := parseSYN(pkt, time.Now().UTC())
	if !ok || ev.SrcPort != 49152 || ev.DstPort != 80 || ev.DstIP.String() != "169.254.169.254" {
		t.Fatalf("unexpected SYN parse: ok=%v ev=%+v", ok, ev)
	}
	pkt[33] = 0x10 // SYN-ACK is not a new SYN attempt
	if _, ok := parseSYN(pkt, time.Now().UTC()); ok {
		t.Fatal("SYN-ACK accepted as an attempt")
	}
}

func TestLookupPersistenceAcrossRestart(t *testing.T) {
	dir := observerDir(t)
	keyPath, pub := testKey(t, dir, 0600)
	sock := filepath.Join(dir, "observer.sock")
	ledger := filepath.Join(dir, "lookup.json")
	cfg := config{
		SocketPath: sock, KeyFile: keyPath, PolicyDigest: testPolicy,
		ControlAddr: "127.0.0.1:0", SpentMicros: 17, LookupPath: ledger, PacketObserve: false,
	}
	rt := factory.OrderRuntime{
		SocketPath: sock, ObserverKey: pub, PolicyDigest: testPolicy,
		TimeoutSeconds: 5, Model: "private-model-name",
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	srv, err := startObserver(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rt.Meter(ctx, "cube-persist", "token-persist", "private-model-name", 50, func(context.Context) error { return nil }); err != nil {
		srv.shutdown()
		t.Fatalf("Meter: %v", err)
	}
	srv.shutdown()
	fi, err := os.Lstat(ledger)
	if err != nil || fi.Mode().Perm() != 0600 {
		t.Fatalf("lookup ledger mode: %v, %v", fi, err)
	}
	srv2, err := startObserver(cfg)
	if err != nil {
		t.Fatalf("restart with lookup ledger: %v", err)
	}
	defer srv2.shutdown()
	recovered, err := rt.LookupUsage(ctx, "cube-persist", "token-persist", "private-model-name", 50)
	if err != nil {
		t.Fatalf("LookupUsage after restart: %v", err)
	}
	if recovered.Completion.Report.SpentMicros != 17 || rt.VerifyUsage(recovered, "cube-persist", "token-persist", "private-model-name", 50) != nil {
		t.Fatalf("recovered usage invalid: %+v", recovered)
	}
}
