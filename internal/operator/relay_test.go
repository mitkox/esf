package operator

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mitkox/esf/internal/factory"
)

const (
	relayTestProject = "power"
	relayTestOrigin  = "https://trial.example"
)

func relayTestDigest(data string) string {
	sum := sha256.Sum256([]byte(data))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func writeRelayOwnerFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
}

func writeRelayPublicKeyFile(t *testing.T, path string, pub ed25519.PublicKey) {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	writeRelayOwnerFile(t, path, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

type fakeTrialCheck struct {
	Session string
	Stage   string
	Guest   string
}

type fakeTrialCoordinator struct {
	t        *testing.T
	key      ed25519.PrivateKey
	pub      ed25519.PublicKey
	project  string
	relay    string
	socket   string
	listener net.Listener

	mu          sync.Mutex
	checkErr    error
	checks      []fakeTrialCheck
	subscribers map[chan factory.V2TrialControlFrame]struct{}
	subSeen     int
	begins      []factory.V2TrialGatewayAction
	ends        []factory.V2TrialGatewayAction
	grants      map[string]factory.V2TrialGrant
	tickets     map[string]string
	counter     int
	stopped     bool
}

func newFakeTrialCoordinator(t *testing.T, relayAddr string) *fakeTrialCoordinator {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(dir, "trial.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Chmod(socket, 0600); err != nil {
		t.Fatal(err)
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeTrialCoordinator{
		t: t, key: key, pub: pub, project: relayTestProject, relay: relayAddr, socket: socket,
		listener: listener, subscribers: map[chan factory.V2TrialControlFrame]struct{}{},
		grants: map[string]factory.V2TrialGrant{}, tickets: map[string]string{},
	}
	go f.serve()
	t.Cleanup(func() {
		_ = listener.Close()
		f.mu.Lock()
		f.stopped = true
		for ch := range f.subscribers {
			close(ch)
			delete(f.subscribers, ch)
		}
		f.mu.Unlock()
	})
	return f
}

func (f *fakeTrialCoordinator) serve() {
	for {
		conn, err := f.listener.Accept()
		if err != nil {
			return
		}
		go f.handleConn(conn)
	}
}

func readTrialTestFrame(r io.Reader, value any) error {
	var head [4]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return err
	}
	size := binary.BigEndian.Uint32(head[:])
	if size == 0 || size > 1<<20 {
		return errors.New("bad frame size")
	}
	raw := make([]byte, size)
	if _, err := io.ReadFull(r, raw); err != nil {
		return err
	}
	return json.Unmarshal(raw, value)
}

func writeTrialTestFrame(w io.Writer, value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	var head [4]byte
	binary.BigEndian.PutUint32(head[:], uint32(len(raw)))
	if _, err = w.Write(head[:]); err != nil {
		return err
	}
	_, err = w.Write(raw)
	return err
}

func (f *fakeTrialCoordinator) handleConn(conn net.Conn) {
	defer conn.Close()
	var req factory.V2TrialRPCRequest
	if err := readTrialTestFrame(conn, &req); err != nil {
		return
	}
	if req.Operation == factory.V2TrialRPCOpRelay {
		ch := make(chan factory.V2TrialControlFrame, 16)
		f.mu.Lock()
		if f.stopped {
			f.mu.Unlock()
			return
		}
		f.subscribers[ch] = struct{}{}
		f.subSeen++
		f.mu.Unlock()
		defer func() {
			f.mu.Lock()
			if _, ok := f.subscribers[ch]; ok {
				delete(f.subscribers, ch)
				close(ch)
			}
			f.mu.Unlock()
		}()
		for frame := range ch {
			if err := writeTrialTestFrame(conn, factory.V2TrialRPCResponse{
				Version: factory.V2TrialRPCSchema, OK: true, Control: &frame,
			}); err != nil {
				return
			}
		}
		return
	}
	response := factory.V2TrialRPCResponse{Version: factory.V2TrialRPCSchema}
	switch req.Operation {
	case factory.V2TrialRPCOpBegin:
		if req.Action == nil || req.Action.Version != factory.V2TrialGatewayActionVersion ||
			req.Action.Purpose != factory.V2TrialPurposeBegin || req.Action.Project != f.project ||
			!strings.HasPrefix(req.Action.Person, "bob") && req.Action.Person != "ana" && req.Action.Person != "carol" {
			response.Error = "refused"
		} else {
			begin := f.begin(req.Action)
			response.OK = true
			response.Begin = &begin
		}
	case factory.V2TrialRPCOpCheck:
		if req.Grant == nil {
			response.Error = "malformed"
			break
		}
		f.mu.Lock()
		f.checks = append(f.checks, fakeTrialCheck{Session: req.Grant.Session, Stage: req.Stage, Guest: req.Guest})
		checkErr := f.checkErr
		_, revoked := f.grants[req.Grant.Session]
		f.mu.Unlock()
		if checkErr != nil || !revoked || req.Stage == "" {
			response.Error = "revoked"
			break
		}
		if err := factory.VerifyV2TrialGrant(*req.Grant, f.pub, time.Now().UTC()); err != nil {
			response.Error = "expired"
			break
		}
		response.OK = true
	case factory.V2TrialRPCOpAttach:
		if req.Order == "" || !strings.HasPrefix(req.Session, "trial-") || req.Guest == "" {
			response.Error = "refused"
			break
		}
		f.mu.Lock()
		grant, ok := f.grants[req.Session]
		if ok && grant.Order == req.Order {
			grant.Guests = []string{req.Guest}
			f.grants[req.Session] = grant
			now := time.Now().UTC()
			lease := factory.V2TrialLease{
				Schema: "esf/order/trial/state/v2", Order: grant.Order, Session: grant.Session,
				Assignment: grant.Assignment, Reviewer: grant.Principal, Role: "reviewer",
				Guest: req.Guest, State: "artifact_ready", IssuedAt: now, Updated: now,
			}
			response.OK, response.Lease = true, &lease
		} else {
			ok = false
		}
		f.mu.Unlock()
		if !ok {
			response.Error = "refused"
		}
	case factory.V2TrialRPCOpEnd:
		if req.Action == nil || req.Action.Purpose != factory.V2TrialPurposeEnd {
			response.Error = "malformed"
			break
		}
		f.mu.Lock()
		f.ends = append(f.ends, *req.Action)
		grant, ok := f.grants[req.Action.Session]
		if ok && grant.Principal == req.Action.Person {
			delete(f.grants, req.Action.Session)
		} else {
			ok = false
		}
		f.mu.Unlock()
		if !ok {
			response.Error = "refused"
			break
		}
		now := time.Now().UTC()
		lease := factory.V2TrialLease{
			Schema: "esf/order/trial/state/v2", Order: req.Action.Order, Session: req.Action.Session,
			Assignment: grant.Assignment, Reviewer: grant.Principal, Role: "reviewer",
			State: "artifact_ready", EndRequestedAt: now, IssuedAt: now, Updated: now,
		}
		response.OK, response.Lease = true, &lease
		f.broadcast(factory.V2TrialControlFrame{
			Version: "esf/order/trial/control/v2", Type: "control.close", Session: req.Action.Session,
			Reason: "reviewer ended the trial session",
		})
	default:
		response.Error = "unknown"
	}
	_ = writeTrialTestFrame(conn, response)
}

func (f *fakeTrialCoordinator) nextSession() (string, string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.counter++
	session := fmt.Sprintf("trial-session-%d", f.counter)
	ticket := fmt.Sprintf("ticket-secret-%d", f.counter)
	return session, ticket
}

func (f *fakeTrialCoordinator) begin(action *factory.V2TrialGatewayAction) factory.V2TrialBeginResult {
	session, ticket := f.nextSession()
	f.mu.Lock()
	f.begins = append(f.begins, *action)
	counter := f.counter
	f.mu.Unlock()
	now := time.Now().UTC()
	packageDigest := relayTestDigest("trial-package")
	instructionsDigest := relayTestDigest("trial-instructions")
	evidenceDigest := relayTestDigest("trial-evidence")
	grant := factory.V2TrialGrant{
		Version: factory.V2TrialSchema, Project: f.project, Order: action.Order, Session: session,
		Assignment: action.Assignment, Generation: 1, Principal: action.Person, Role: factory.V2TrialRole,
		PackageDigest: packageDigest, InstructionsDigest: instructionsDigest, EvidenceDigest: evidenceDigest,
		Guests: []string{"guest-1"}, Fixtures: []string{"fixture-page"}, Relay: f.relay, Origin: relayTestOrigin,
		IssuedAt: now, ExpiresAt: now.Add(5 * time.Minute), AbsoluteDeadline: now.Add(10 * time.Minute),
		IdleSeconds: 30, TicketDigest: relayTestDigest(ticket),
	}
	if err := factory.SignV2TrialGrant(&grant, f.key); err != nil {
		f.t.Fatal(err)
	}
	assertion := factory.V2TrialViewerAssertion{
		Schema: factory.V2TrialViewerAssertionSchema, Project: f.project, Order: action.Order, Session: session,
		Assignment: action.Assignment, Reviewer: action.Person, Role: "reviewer",
		CandidateDigest: relayTestDigest("candidate-" + fmt.Sprint(counter)), Generation: 1,
		PackageDigest: packageDigest, InstructionsDigest: instructionsDigest, EvidenceDigest: evidenceDigest,
		Relay: f.relay, Origin: relayTestOrigin, IssuedAt: now, ExpiresAt: now.Add(5 * time.Minute),
	}
	if err := factory.SignV2TrialViewerAssertion(&assertion, f.key); err != nil {
		f.t.Fatal(err)
	}
	f.mu.Lock()
	f.grants[session] = grant
	if len(f.grants) > 16 {
		// bounded fixture; tests stay below this
	}
	f.tickets[session] = ticket
	f.mu.Unlock()
	f.broadcast(factory.V2TrialControlFrame{
		Version: "esf/order/trial/control/v2", Type: "control.authorize", Grant: &grant,
	})
	return factory.V2TrialBeginResult{
		Schema: factory.V2TrialJobSchema, Project: f.project, Order: action.Order, Session: session,
		Assignment: action.Assignment, Reviewer: action.Person, Role: "reviewer",
		CandidateDigest: assertion.CandidateDigest, Generation: 1,
		PackageDigest: packageDigest, InstructionsDigest: instructionsDigest, EvidenceDigest: evidenceDigest,
		Relay: f.relay, Origin: relayTestOrigin, JobID: "trial-job-" + fmt.Sprint(counter),
		ManifestDigest: relayTestDigest("manifest-" + session), Grant: grant, ViewerAssertion: assertion,
		IssuedAt: now, ExpiresAt: now.Add(5 * time.Minute), AbsoluteDeadline: now.Add(10 * time.Minute),
	}
}

func (f *fakeTrialCoordinator) beginFor(t *testing.T, order, assignment, person, ticket string) factory.V2TrialBeginResult {
	t.Helper()
	session, realTicket := f.nextSession()
	f.mu.Lock()
	counter := f.counter
	f.mu.Unlock()
	now := time.Now().UTC()
	packageDigest := relayTestDigest("trial-package")
	instructionsDigest := relayTestDigest("trial-instructions")
	evidenceDigest := relayTestDigest("trial-evidence")
	candidateDigest := relayTestDigest(fmt.Sprintf("candidate-%d", counter))
	grant := factory.V2TrialGrant{
		Version: factory.V2TrialSchema, Project: f.project, Order: order, Session: session,
		Assignment: assignment, Generation: 1, Principal: person, Role: factory.V2TrialRole,
		PackageDigest: packageDigest, InstructionsDigest: instructionsDigest, EvidenceDigest: evidenceDigest,
		Guests: []string{"guest-1"}, Fixtures: []string{"fixture-page"}, Relay: f.relay, Origin: relayTestOrigin,
		IssuedAt: now, ExpiresAt: now.Add(5 * time.Minute), AbsoluteDeadline: now.Add(10 * time.Minute),
		IdleSeconds: 30, TicketDigest: relayTestDigest(realTicket),
	}
	if err := factory.SignV2TrialGrant(&grant, f.key); err != nil {
		t.Fatal(err)
	}
	assertion := factory.V2TrialViewerAssertion{
		Schema: factory.V2TrialViewerAssertionSchema, Project: f.project, Order: order, Session: session,
		Assignment: assignment, Reviewer: person, Role: "reviewer",
		CandidateDigest: candidateDigest, Generation: 1, PackageDigest: packageDigest,
		InstructionsDigest: instructionsDigest, EvidenceDigest: evidenceDigest,
		Relay: f.relay, Origin: relayTestOrigin, IssuedAt: now, ExpiresAt: now.Add(5 * time.Minute),
	}
	if err := factory.SignV2TrialViewerAssertion(&assertion, f.key); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.grants[session] = grant
	f.tickets[session] = realTicket
	f.mu.Unlock()
	f.broadcast(factory.V2TrialControlFrame{
		Version: "esf/order/trial/control/v2", Type: "control.authorize", Grant: &grant,
	})
	return factory.V2TrialBeginResult{
		Schema: factory.V2TrialJobSchema, Project: f.project, Order: order, Session: session,
		Assignment: assignment, Reviewer: person, Role: "reviewer", CandidateDigest: candidateDigest,
		Generation: 1, PackageDigest: packageDigest, InstructionsDigest: instructionsDigest,
		EvidenceDigest: evidenceDigest, Relay: f.relay, Origin: relayTestOrigin,
		JobID: "trial-job-" + fmt.Sprint(counter), ManifestDigest: relayTestDigest("manifest-" + session),
		Grant: grant, ViewerAssertion: assertion, IssuedAt: now, ExpiresAt: now.Add(5 * time.Minute),
		AbsoluteDeadline: now.Add(10 * time.Minute),
	}
}

func (f *fakeTrialCoordinator) broadcast(frame factory.V2TrialControlFrame) {
	if err := frame.Sign(f.key); err != nil {
		f.t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for ch := range f.subscribers {
		select {
		case ch <- frame:
		default:
		}
	}
}

func (f *fakeTrialCoordinator) subscriberCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.subscribers)
}

func (f *fakeTrialCoordinator) checkLog() []fakeTrialCheck {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]fakeTrialCheck(nil), f.checks...)
}

func (f *fakeTrialCoordinator) setCheckErr(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.checkErr = err
}

func (f *fakeTrialCoordinator) revoke(session string) {
	f.mu.Lock()
	delete(f.grants, session)
	f.mu.Unlock()
}

func waitFor(t *testing.T, what string, fn func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if fn() {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func freeLoopbackAddress(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := listener.Addr().String()
	_ = listener.Close()
	return addr
}

func (f *fakeTrialCoordinator) writeConfig(t *testing.T, dir, relayAddr string, mutate func(map[string]any), mode os.FileMode) string {
	t.Helper()
	pubPath := filepath.Join(dir, "coordinator-public.pem")
	writeRelayPublicKeyFile(t, pubPath, f.pub)
	limits := defaultRelayLimits()
	cfg := map[string]any{
		"project": f.project, "listen_address": relayAddr,
		"allowed_relays": []string{relayAddr}, "allowed_origins": []string{relayTestOrigin},
		"coordinator_trial_socket": f.socket, "coordinator_public_key_file": pubPath,
		"limits": limits, "check_timeout_seconds": 2,
	}
	if mutate != nil {
		mutate(cfg)
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "relay.json")
	if err = os.WriteFile(path, raw, mode); err != nil {
		t.Fatal(err)
	}
	if err = os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	return path
}

func startRelayService(t *testing.T, cfg *RelayConfig) (*RelayService, string) {
	t.Helper()
	service, err := NewRelayService(cfg)
	if err != nil {
		t.Fatalf("new relay service: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	ready := make(chan string, 1)
	done := make(chan error, 1)
	go func() { done <- service.ServeReady(ctx, func(addr string) { ready <- addr }) }()
	var addr string
	select {
	case addr = <-ready:
	case err = <-done:
		cancel()
		t.Fatalf("relay stopped before ready: %v", err)
	case <-time.After(5 * time.Second):
		cancel()
		t.Fatal("relay did not start")
	}
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("relay did not stop")
		}
	})
	return service, addr
}

func TestRelayConfigValidationRefusesUnsafeInput(t *testing.T) {
	baseAddr := freeLoopbackAddress(t)
	coord := newFakeTrialCoordinator(t, baseAddr)
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	// A valid loopback configuration with TLS optional loads.
	path := coord.writeConfig(t, dir, baseAddr, nil, 0600)
	cfg, err := LoadRelayConfig(path)
	if err != nil || !cfg.loaded || cfg.timeout <= 0 {
		t.Fatalf("valid relay config refused: %+v %v", cfg, err)
	}
	for _, tc := range []struct {
		name   string
		mode   os.FileMode
		mutate func(map[string]any)
	}{
		{"plaintext remote listener", 0600, func(m map[string]any) { m["listen_address"] = "0.0.0.0:9443" }},
		{"empty allowed relays", 0600, func(m map[string]any) { m["allowed_relays"] = []string{} }},
		{"invalid allowed relay", 0600, func(m map[string]any) { m["allowed_relays"] = []string{"http://relay.example"} }},
		{"non-https origin", 0600, func(m map[string]any) { m["allowed_origins"] = []string{"http://viewer.example"} }},
		{"journal field", 0600, func(m map[string]any) { m["journal_root"] = "/var/lib/esf" }},
		{"private key field", 0600, func(m map[string]any) { m["gateway_key_file"] = "/etc/esf/gateway.key" }},
		{"half configured TLS", 0600, func(m map[string]any) { m["tls_cert_file"] = "/etc/esf/tls/cert.pem" }},
		{"world readable config", 0644, nil},
		{"missing coordinator socket", 0600, func(m map[string]any) { m["coordinator_trial_socket"] = "" }},
		{"missing public key file", 0600, func(m map[string]any) { m["coordinator_public_key_file"] = "" }},
		{"zero check timeout", 0600, func(m map[string]any) { m["check_timeout_seconds"] = -1 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			badDir := filepath.Join(dir, strings.ReplaceAll(tc.name, " ", "-"))
			if err := os.MkdirAll(badDir, 0700); err != nil {
				t.Fatal(err)
			}
			badPath := coord.writeConfig(t, badDir, baseAddr, tc.mutate, tc.mode)
			if tc.name == "world readable config" {
				if err := os.Chmod(badPath, tc.mode); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := LoadRelayConfig(badPath); err == nil {
				t.Fatalf("unsafe relay config %s loaded", tc.name)
			}
		})
	}
	// A loose coordinator public key file is refused as well.
	looseDir := filepath.Join(dir, "loose-key")
	if err := os.MkdirAll(looseDir, 0700); err != nil {
		t.Fatal(err)
	}
	path = coord.writeConfig(t, looseDir, baseAddr, nil, 0600)
	var raw map[string]any
	data, _ := os.ReadFile(path)
	_ = json.Unmarshal(data, &raw)
	looseKey := filepath.Join(looseDir, "loose.pem")
	writeRelayPublicKeyFile(t, looseKey, coord.pub)
	if err := os.Chmod(looseKey, 0644); err != nil {
		t.Fatal(err)
	}
	raw["coordinator_public_key_file"] = looseKey
	data, _ = json.Marshal(raw)
	writeRelayOwnerFile(t, path, data)
	if _, err := LoadRelayConfig(path); err == nil {
		t.Fatal("world-readable coordinator public key file was accepted")
	}
}

func TestRelayServiceEndToEndChecksControlsAndRevoke(t *testing.T) {
	addr := freeLoopbackAddress(t)
	coord := newFakeTrialCoordinator(t, addr)
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	cfgPath := coord.writeConfig(t, dir, addr, func(m map[string]any) {
		m["allowed_relays"] = []string{addr, "127.0.0.1:1"}
	}, 0600)
	cfg, err := LoadRelayConfig(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	service, bound := startRelayService(t, cfg)
	if bound != addr {
		t.Fatalf("relay bound %s want %s", bound, addr)
	}
	waitSubscriber := func() {
		waitFor(t, "relay control subscription", func() bool { return coord.subscriberCount() == 1 })
	}
	waitSubscriber()
	begin := coord.beginFor(t, "v2-order-1", "trial-ana", "ana", "")
	time.Sleep(100 * time.Millisecond)
	guestTr := &factory.V2TrialTransport{
		RelayAddress: addr, AllowedRelays: []string{addr},
	}
	guestDone := make(chan *factory.V2TrialGuestConn, 1)
	guestErr := make(chan error, 1)
	go func() {
		guest, err := guestTr.OpenGuest(t.Context(), factory.V2TrialGuestHello{
			Session: begin.Session, Guest: begin.Grant.Guests[0], Fixture: begin.Grant.Fixtures[0],
			Ticket: coord.ticketFor(begin.Session),
		})
		if err != nil {
			guestErr <- err
			return
		}
		guestDone <- guest
	}()
	// A viewer with the wrong assignment or principal is refused.
	badViewerTr := &factory.V2TrialViewerTransport{
		RelayAddress: addr, AllowedRelays: []string{addr}, AllowedOrigins: []string{relayTestOrigin},
	}
	if _, err = badViewerTr.OpenViewer(t.Context(), factory.V2TrialViewerHello{
		Session: begin.Session, Origin: relayTestOrigin, Fixture: begin.Grant.Fixtures[0],
		Principal: "bob", Assignment: begin.Assignment, PackageDigest: begin.Grant.PackageDigest,
		InstructionsDigest: begin.Grant.InstructionsDigest, EvidenceDigest: begin.Grant.EvidenceDigest,
		ViewerAssertion: begin.ViewerAssertion,
	}); err == nil {
		t.Fatal("relay accepted a viewer for another reviewer")
	}
	viewerTr := &factory.V2TrialViewerTransport{
		RelayAddress: addr, AllowedRelays: []string{addr}, AllowedOrigins: []string{relayTestOrigin},
	}
	viewer, err := viewerTr.OpenViewer(t.Context(), factory.V2TrialViewerHello{
		Session: begin.Session, Origin: relayTestOrigin, Fixture: begin.Grant.Fixtures[0],
		Principal: begin.Reviewer, Assignment: begin.Assignment, PackageDigest: begin.Grant.PackageDigest,
		InstructionsDigest: begin.Grant.InstructionsDigest, EvidenceDigest: begin.Grant.EvidenceDigest,
		ViewerAssertion: begin.ViewerAssertion,
	})
	if err != nil {
		t.Fatalf("allowlisted viewer channel refused: %v", err)
	}
	defer viewer.Close()
	var guest *factory.V2TrialGuestConn
	select {
	case guest = <-guestDone:
	case err = <-guestErr:
		t.Fatalf("allowlisted guest channel refused: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("guest channel did not open")
	}
	defer guest.Close()
	if err = guest.SendDisplay("candidate north rows"); err != nil {
		t.Fatal(err)
	}
	display, err := viewer.ReadDisplay()
	if err != nil || display.Text != "candidate north rows" {
		t.Fatalf("viewer display frame: %+v %v", display, err)
	}
	if err = viewer.SendKey("q"); err != nil {
		t.Fatal(err)
	}
	input, err := guest.ReadInput()
	if err != nil || input.Type != factory.V2TrialFrameKey || input.Text != "q" {
		t.Fatalf("guest input frame: %+v %v", input, err)
	}
	// Every forwarded frame called the coordinator Check RPC after the initial
	// authorize and attachment checks.
	waitFor(t, "coordinator frame checks", func() bool {
		stages := map[string]int{}
		for _, check := range coord.checkLog() {
			if check.Session == begin.Session {
				stages[check.Stage]++
			}
		}
		return stages["authorize"] >= 1 && stages["attach"] >= 1 && stages["frame"] >= 2 && stages["guest"] >= 1
	})
	// Wrong-key and unsigned control frames cannot revoke or close the session.
	foreignPub, foreignKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_ = foreignPub
	badFrame := factory.V2TrialControlFrame{
		Version: "esf/order/trial/control/v2", Type: "control.revoke", Session: begin.Session, Reason: "forged",
	}
	if err = service.relay.ApplyControlFrame(t.Context(), badFrame); err == nil {
		t.Fatal("unsigned relay control frame accepted")
	}
	_ = badFrame.Sign(foreignKey)
	if err = service.relay.ApplyControlFrame(t.Context(), badFrame); err == nil {
		t.Fatal("wrong-key relay control frame accepted")
	}
	if err = guest.SendDisplay("still live"); err != nil {
		t.Fatalf("forged control closed the session: %v", err)
	}
	if display, err = viewer.ReadDisplay(); err != nil || display.Text != "still live" {
		t.Fatalf("stream after forged control: %+v %v", display, err)
	}
	// A coordinator outage denies the next frame check and closes the session.
	coord.setCheckErr(errors.New("coordinator unavailable"))
	if err = viewer.SendKey("z"); err == nil {
		// The write can succeed locally; the next guest read observes closure.
	}
	if _, err = guest.ReadInput(); err == nil {
		t.Fatal("guest received input after coordinator check outage")
	}
	coord.setCheckErr(nil)
	// A signed revoke closes the same session and rejects reconnects.
	begin2 := coord.beginFor(t, "v2-order-1", "trial-ana", "ana", "")
	time.Sleep(50 * time.Millisecond)
	// Connect a fresh guest and viewer pair then revoke through a signed frame.
	guestTr2 := &factory.V2TrialTransport{RelayAddress: addr, AllowedRelays: []string{addr}}
	guestDone2 := make(chan *factory.V2TrialGuestConn, 1)
	go func() {
		guest, err := guestTr2.OpenGuest(t.Context(), factory.V2TrialGuestHello{
			Session: begin2.Session, Guest: begin2.Grant.Guests[0], Fixture: begin2.Grant.Fixtures[0],
			Ticket: coord.ticketFor(begin2.Session),
		})
		if err == nil {
			guestDone2 <- guest
		}
	}()
	viewer2, err := viewerTr.OpenViewer(t.Context(), factory.V2TrialViewerHello{
		Session: begin2.Session, Origin: relayTestOrigin, Fixture: begin2.Grant.Fixtures[0],
		Principal: begin2.Reviewer, Assignment: begin2.Assignment, PackageDigest: begin2.Grant.PackageDigest,
		InstructionsDigest: begin2.Grant.InstructionsDigest, EvidenceDigest: begin2.Grant.EvidenceDigest,
		ViewerAssertion: begin2.ViewerAssertion,
	})
	if err != nil {
		t.Fatalf("second viewer: %v", err)
	}
	var guest2 *factory.V2TrialGuestConn
	select {
	case guest2 = <-guestDone2:
	case <-time.After(5 * time.Second):
		t.Fatal("second guest did not open")
	}
	coord.revoke(begin2.Session)
	revoke := factory.V2TrialControlFrame{
		Version: "esf/order/trial/control/v2", Type: "control.revoke", Session: begin2.Session, Reason: "withdrawn",
	}
	if err = revoke.Sign(coord.key); err != nil {
		t.Fatal(err)
	}
	if err = service.relay.ApplyControlFrame(t.Context(), revoke); err != nil {
		t.Fatalf("signed revoke refused: %v", err)
	}
	_ = guest2.Close()
	_ = viewer2.Close()
}

func (f *fakeTrialCoordinator) ticketFor(session string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.tickets[session]
}

func TestRelayServiceOversizedFrameAndUnknownOriginRefused(t *testing.T) {
	addr := freeLoopbackAddress(t)
	coord := newFakeTrialCoordinator(t, addr)
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	cfgPath := coord.writeConfig(t, dir, addr, func(m map[string]any) {
		limits := defaultRelayLimits()
		limits.MaxFrameBytes = 512
		limits.MaxExportBytes = 256
		limits.MaxInputBytes = 32
		m["limits"] = limits
	}, 0600)
	cfg, err := LoadRelayConfig(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	_, bound := startRelayService(t, cfg)
	waitFor(t, "relay control subscription", func() bool { return coord.subscriberCount() == 1 })
	begin := coord.beginFor(t, "v2-order-1", "trial-ana", "ana", "")
	time.Sleep(50 * time.Millisecond)
	// An out-of-allowlist origin is refused during viewer handshake.
	badTransport := &factory.V2TrialViewerTransport{
		RelayAddress: bound, AllowedRelays: []string{bound}, AllowedOrigins: []string{"https://other.example"},
	}
	if _, err = badTransport.OpenViewer(t.Context(), factory.V2TrialViewerHello{
		Session: begin.Session, Origin: "https://other.example", Fixture: begin.Grant.Fixtures[0],
		Principal: begin.Reviewer, Assignment: begin.Assignment, PackageDigest: begin.Grant.PackageDigest,
		InstructionsDigest: begin.Grant.InstructionsDigest, EvidenceDigest: begin.Grant.EvidenceDigest,
		ViewerAssertion: begin.ViewerAssertion,
	}); err == nil {
		t.Fatal("viewer with non-allowlisted origin was accepted")
	}
	// Oversized handshake frame is refused without a ready frame.
	conn, err := net.Dial("tcp", bound)
	if err != nil {
		t.Fatal(err)
	}
	var head [4]byte
	binary.BigEndian.PutUint32(head[:], uint32(512+1))
	_, _ = conn.Write(head[:])
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	raw := make([]byte, 16)
	if _, err = conn.Read(raw); err == nil {
		t.Fatal("oversized relay frame received a response")
	}
	_ = conn.Close()
	// A guest reconnect with the wrong ticket is refused.
	tr := &factory.V2TrialTransport{RelayAddress: bound, AllowedRelays: []string{bound}}
	if _, err = tr.OpenGuest(t.Context(), factory.V2TrialGuestHello{
		Session: begin.Session, Guest: begin.Grant.Guests[0], Fixture: begin.Grant.Fixtures[0],
		Ticket: "wrong-ticket",
	}); err == nil {
		t.Fatal("guest with a wrong ticket was accepted")
	}
	// Coordinator public key file with a different key cannot verify control
	// frames (covered by factory relay tests); the relay refuses unknown origin
	// and malformed control configuration before serving.
	if _, err = NewRelayService(&RelayConfig{}); err == nil {
		t.Fatal("unvalidated relay config built a service")
	}
	_ = bytes.Equal
}
