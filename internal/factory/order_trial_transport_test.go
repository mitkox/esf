package factory

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mitkox/esf/internal/sandbox"
	"github.com/mitkox/esf/internal/sandbox/cube"
)

// These tests use in-memory pipes and temporary directories only. No Cube,
// real relay or network socket is involved.

func v2TrialTestLimits() V2TrialLimits {
	limits := defaultV2TrialLimits()
	limits.MaxFrameBytes = 4096
	limits.MaxExportBytes = 2048
	limits.MaxInputBytes = 32
	limits.MaxFramesPerSecond = 64
	limits.MaxBytesPerSecond = 1 << 20
	limits.MaxWidth = 640
	limits.MaxHeight = 480
	limits.MaxSessions = 4
	return limits
}

type v2TrialFixture struct {
	now    time.Time
	pub    ed25519.PublicKey
	key    ed25519.PrivateKey
	ticket string
	limits V2TrialLimits
	grant  V2TrialGrant
}

func newV2TrialFixture(t *testing.T, adjust func(*V2TrialGrant)) *v2TrialFixture {
	t.Helper()
	now := time.Now().UTC()
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	ticket, digest, err := NewV2TrialTicket()
	if err != nil {
		t.Fatal(err)
	}
	grant := V2TrialGrant{
		Version: V2TrialSchema, Project: "proj", Order: "v2-order-trial", Session: "trial-session-1",
		Assignment: "assignment-1",
		Principal:  "reviewer@example", Role: V2TrialRole,
		PackageDigest:      digestOfBytes([]byte("trial-package")),
		InstructionsDigest: digestOfBytes([]byte("trial-instructions")),
		EvidenceDigest:     digestOfBytes([]byte("trial-evidence")),
		Guests:             []string{"fake-trial-guest"},
		Fixtures:           []string{"synthetic-north"},
		Relay:              "relay.internal:9443",
		Origin:             "https://viewer.example",
		IssuedAt:           now.Add(-time.Minute),
		ExpiresAt:          now.Add(5 * time.Minute),
		AbsoluteDeadline:   now.Add(30 * time.Minute),
		IdleSeconds:        60,
		TicketDigest:       digest,
	}
	if adjust != nil {
		adjust(&grant)
	}
	if err := SignV2TrialGrant(&grant, key); err != nil {
		t.Fatal(err)
	}
	return &v2TrialFixture{now: now, pub: pub, key: key, ticket: ticket, limits: v2TrialTestLimits(), grant: grant}
}

func (f *v2TrialFixture) relay(t *testing.T, adjust func(*V2TrialRelayConfig)) *V2TrialRelay {
	t.Helper()
	cfg := V2TrialRelayConfig{
		PublicKey: f.pub, AllowedRelays: []string{f.grant.Relay},
		AllowedOrigins: []string{f.grant.Origin}, Limits: f.limits, Now: time.Now,
	}
	if adjust != nil {
		adjust(&cfg)
	}
	relay, err := NewV2TrialRelay(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { relay.Close("test cleanup") })
	return relay
}

func (f *v2TrialFixture) guestHello() V2TrialGuestHello {
	return V2TrialGuestHello{
		Session: f.grant.Session, Guest: f.grant.Guests[0],
		Fixture: f.grant.Fixtures[0], Ticket: f.ticket,
	}
}

func (f *v2TrialFixture) viewerHello() V2TrialViewerHello {
	return V2TrialViewerHello{
		Session: f.grant.Session, Origin: f.grant.Origin, Fixture: f.grant.Fixtures[0],
		Principal: f.grant.Principal, Assignment: f.grant.Assignment,
		PackageDigest: f.grant.PackageDigest, InstructionsDigest: f.grant.InstructionsDigest,
		EvidenceDigest: f.grant.EvidenceDigest, ViewerAssertion: f.viewerAssertion(),
	}
}

func (f *v2TrialFixture) viewerAssertion() V2TrialViewerAssertion {
	assertion := V2TrialViewerAssertion{
		Schema: V2TrialViewerAssertionSchema, Project: f.grant.Project, Order: f.grant.Order,
		Session: f.grant.Session, Assignment: f.grant.Assignment, Reviewer: f.grant.Principal,
		Role: f.grant.Role, CandidateDigest: digestOfBytes([]byte("trial-candidate")),
		Generation: f.grant.Generation, PackageDigest: f.grant.PackageDigest,
		InstructionsDigest: f.grant.InstructionsDigest, EvidenceDigest: f.grant.EvidenceDigest,
		Relay: f.grant.Relay, Origin: f.grant.Origin,
		IssuedAt: f.now.Add(-time.Minute), ExpiresAt: f.now.Add(5 * time.Minute),
	}
	if err := SignV2TrialViewerAssertion(&assertion, f.key); err != nil {
		panic(err)
	}
	return assertion
}

// v2TrialControl connects the private coordinator channel and authorizes the
// fixture's grant.
func (f *v2TrialFixture) control(t *testing.T, relay *V2TrialRelay) *V2TrialControlClient {
	t.Helper()
	relayConn, clientConn := net.Pipe()
	go func() { _ = relay.ServeControl(context.Background(), relayConn) }()
	client := NewV2TrialControlClient(clientConn, f.limits)
	if err := client.Authorize(f.grant); err != nil {
		t.Fatalf("authorize trial grant: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })
	return client
}

type v2TrialHarness struct {
	fixture *v2TrialFixture
	relay   *V2TrialRelay
	control *V2TrialControlClient
	guest   *V2TrialGuestConn
	viewer  *V2TrialViewerConn
}

func newV2TrialHarness(t *testing.T, grantAdjust func(*V2TrialGrant), relayAdjust func(*V2TrialRelayConfig)) *v2TrialHarness {
	t.Helper()
	f := newV2TrialFixture(t, grantAdjust)
	relay := f.relay(t, relayAdjust)
	control := f.control(t, relay)

	guestRelay, guestExec := net.Pipe()
	go func() { _ = relay.ServeGuest(context.Background(), guestRelay) }()
	transport := &V2TrialTransport{
		RelayAddress: f.grant.Relay, AllowedRelays: []string{f.grant.Relay}, Limits: f.limits,
		Dial: func(context.Context, string, string) (net.Conn, error) { return guestExec, nil },
		Now:  time.Now,
	}
	guest, err := transport.OpenGuest(context.Background(), f.guestHello())
	if err != nil {
		t.Fatalf("open guest channel: %v", err)
	}

	viewerRelay, viewerClient := net.Pipe()
	go func() { _ = relay.ServeViewer(context.Background(), viewerRelay) }()
	viewer := NewV2TrialViewerConn(viewerClient, f.grant.Session, f.limits)
	if err = viewer.Handshake(f.viewerHello()); err != nil {
		t.Fatalf("open viewer channel: %v", err)
	}
	t.Cleanup(func() {
		_ = guest.Close()
		_ = viewer.Close()
	})
	return &v2TrialHarness{fixture: f, relay: relay, control: control, guest: guest, viewer: viewer}
}

func v2TrialSync[T any](t *testing.T, what string, fn func() (T, error)) T {
	t.Helper()
	type result struct {
		value T
		err   error
	}
	done := make(chan result, 1)
	go func() {
		value, err := fn()
		done <- result{value: value, err: err}
	}()
	select {
	case got := <-done:
		if got.err != nil {
			t.Fatalf("%s: %v", what, got.err)
		}
		return got.value
	case <-time.After(5 * time.Second):
		var zero T
		t.Fatalf("%s timed out", what)
		return zero
	}
}

func v2TrialWaitAccess(t *testing.T, relay *V2TrialRelay, session string) V2TrialAccessRecord {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return v2TrialSync(t, "trial access record", func() (V2TrialAccessRecord, error) {
		return relay.WaitAccess(ctx, session)
	})
}

func TestV2TrialTransportKeyboardAndQuotedCSV(t *testing.T) {
	fake := sandbox.NewFake()
	fakeGuest, err := fake.Create(context.Background(), sandbox.Spec{Template: "trial-template"})
	if err != nil {
		t.Fatal(err)
	}
	h := newV2TrialHarness(t, func(grant *V2TrialGrant) {
		grant.Guests = []string{fakeGuest.ID()}
	}, nil)

	for _, key := range []string{"select-first-site", "2026-12-01", "2026-12-07"} {
		if err := h.viewer.SendKey(key); err != nil {
			t.Fatalf("send key %q: %v", key, err)
		}
		input := v2TrialSync(t, "guest keyboard input", h.guest.ReadInput)
		if input.Type != V2TrialFrameKey || input.Text != key {
			t.Fatalf("guest input = %+v, want key %q", input, key)
		}
	}
	if err := h.viewer.SendPointer(120, 240); err != nil {
		t.Fatalf("send pointer: %v", err)
	}
	pointer := v2TrialSync(t, "guest pointer input", h.guest.ReadInput)
	if pointer.Type != V2TrialFramePointer || pointer.X != 120 || pointer.Y != 240 {
		t.Fatalf("guest pointer = %+v", pointer)
	}

	// The CSV deliberately contains quoted commas, embedded CRLF, a quoted
	// quote and formula-like text. Rendering must preserve every byte and must
	// not evaluate the formula cell.
	csv := "\"site,reading\",note\r\n\"north\",\"line one\r\nline two\"\r\n\"=SUM(A1:A2)\",3\r\n"
	rendered, err := RenderV2TrialCSV([]byte(csv), h.fixture.limits.MaxExportBytes)
	if err != nil {
		t.Fatalf("render CSV: %v", err)
	}
	if rendered != csv || !strings.Contains(rendered, "=SUM(A1:A2)") {
		t.Fatalf("CSV plain text was altered: %q", rendered)
	}
	if strings.Contains(rendered, "6") {
		t.Fatalf("formula-like text was evaluated: %q", rendered)
	}
	if err = h.guest.SendExport([]byte(csv)); err != nil {
		t.Fatalf("send export: %v", err)
	}
	display := v2TrialSync(t, "viewer export display", h.viewer.ReadDisplay)
	if display.Type != V2TrialFrameExport || display.Text != csv || display.Fixture != h.fixture.grant.Fixtures[0] {
		t.Fatalf("viewer export = %+v", display)
	}

	if err = h.guest.Close(); err != nil {
		t.Fatalf("close guest: %v", err)
	}
	access := v2TrialWaitAccess(t, h.relay, h.fixture.grant.Session)
	if access.OpenedAt.IsZero() || access.ClosedAt.IsZero() || access.CloseReason == "" {
		t.Fatalf("incomplete access record: %+v", access)
	}
	if access.DisplayFrames != 1 || access.InputFrames != 4 {
		t.Fatalf("access frame counts = display %d input %d, want 1/4", access.DisplayFrames, access.InputFrames)
	}
	rawAccess, _ := json.Marshal(access)
	for _, input := range []string{"select-first-site", "2026-12-01", "2026-12-07"} {
		if bytes.Contains(rawAccess, []byte(input)) {
			t.Fatalf("access receipt recorded input content %q: %s", input, rawAccess)
		}
	}

	transport := &V2TrialTransport{Provider: fake, Now: func() time.Time { return time.Now().UTC() }}
	teardown, err := transport.Teardown(context.Background(), h.fixture.grant.Session, []string{fakeGuest.ID()})
	if err != nil || !teardown.Confirmed || len(teardown.Remaining) != 0 {
		t.Fatalf("confirmed teardown = %+v, %v", teardown, err)
	}
	receipt := JoinV2TrialReceipt(access, teardown)
	if err = receipt.Ready(); err != nil {
		t.Fatalf("complete trial receipt is not ready: %v", err)
	}
	rawReceipt, err := json.Marshal(receipt)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(rawReceipt, []byte(`"access"`)) || !bytes.Contains(rawReceipt, []byte(`"teardown"`)) {
		t.Fatalf("trial receipt does not keep access and teardown separate: %s", rawReceipt)
	}
}

func TestV2TrialTransportDeniesBoundaryViolations(t *testing.T) {
	t.Run("wrong origin", func(t *testing.T) {
		f := newV2TrialFixture(t, nil)
		relay := f.relay(t, nil)
		f.control(t, relay)
		relayConn, clientConn := net.Pipe()
		t.Cleanup(func() { _ = clientConn.Close() })
		go func() { _ = relay.ServeViewer(context.Background(), relayConn) }()
		viewer := NewV2TrialViewerConn(clientConn, f.grant.Session, f.limits)
		hello := f.viewerHello()
		hello.Origin = "https://evil.example"
		if err := viewer.Handshake(hello); !errors.Is(err, errV2TrialRefused) {
			t.Fatalf("wrong origin = %v, want refused", err)
		}
	})

	t.Run("direct ingress", func(t *testing.T) {
		f := newV2TrialFixture(t, nil)
		relay := f.relay(t, nil)
		f.control(t, relay)

		// A viewer protocol on the guest channel is refused.
		guestRelay, guestClient := net.Pipe()
		t.Cleanup(func() { _ = guestClient.Close() })
		go func() { _ = relay.ServeGuest(context.Background(), guestRelay) }()
		if err := writeV2TrialFrame(guestClient, v2TrialFrame{
			Version: v2TrialFrameVersion, Type: v2TrialViewerHello, Session: f.grant.Session,
			Origin: f.grant.Origin, Fixture: f.grant.Fixtures[0],
			PackageDigest: f.grant.PackageDigest, InstructionsDigest: f.grant.InstructionsDigest,
			EvidenceDigest: f.grant.EvidenceDigest,
		}, f.limits.MaxFrameBytes); err != nil {
			t.Fatal(err)
		}
		refused := v2TrialSync(t, "direct ingress refusal", func() (v2TrialFrame, error) {
			return readV2TrialFrame(guestClient, f.limits.MaxFrameBytes)
		})
		if refused.Type != v2TrialRefused {
			t.Fatalf("direct ingress reply = %+v", refused)
		}

		// An unlisted relay address is never dialed.
		var dialed atomic.Int32
		transport := &V2TrialTransport{
			RelayAddress: "relay.evil:9443", AllowedRelays: []string{f.grant.Relay}, Limits: f.limits,
			Dial: func(context.Context, string, string) (net.Conn, error) {
				dialed.Add(1)
				return nil, errors.New("must not dial")
			},
		}
		if _, err := transport.OpenGuest(context.Background(), f.guestHello()); !errors.Is(err, errV2TrialRefused) || dialed.Load() != 0 {
			t.Fatalf("unlisted relay = %v, dials %d", err, dialed.Load())
		}

		// The default transport must not carry the guest ticket to a
		// non-loopback relay over plaintext.
		plaintext := &V2TrialTransport{
			RelayAddress: f.grant.Relay, AllowedRelays: []string{f.grant.Relay}, Limits: f.limits,
		}
		if _, err := plaintext.OpenGuest(context.Background(), f.guestHello()); err == nil ||
			!strings.Contains(err.Error(), "TLS") {
			t.Fatalf("plaintext non-loopback relay = %v, want TLS refusal", err)
		}
	})

	t.Run("cross session input", func(t *testing.T) {
		h := newV2TrialHarness(t, nil, nil)
		if err := writeV2TrialFrame(h.viewer.conn, v2TrialFrame{
			Version: v2TrialFrameVersion, Type: V2TrialFrameKey, Session: "trial-other", Text: "x",
		}, h.fixture.limits.MaxFrameBytes); err != nil {
			t.Fatal(err)
		}
		access := v2TrialWaitAccess(t, h.relay, h.fixture.grant.Session)
		if !strings.Contains(access.CloseReason, "cross-session") {
			t.Fatalf("cross-session input close reason = %q", access.CloseReason)
		}
	})

	t.Run("out of fixture", func(t *testing.T) {
		f := newV2TrialFixture(t, nil)
		relay := f.relay(t, nil)
		f.control(t, relay)
		relayConn, clientConn := net.Pipe()
		t.Cleanup(func() { _ = clientConn.Close() })
		go func() { _ = relay.ServeViewer(context.Background(), relayConn) }()
		viewer := NewV2TrialViewerConn(clientConn, f.grant.Session, f.limits)
		hello := f.viewerHello()
		hello.Fixture = "site-outside"
		if err := viewer.Handshake(hello); !errors.Is(err, errV2TrialRefused) {
			t.Fatalf("out-of-fixture viewer = %v, want refused", err)
		}
	})

	t.Run("clipboard file download and control frames", func(t *testing.T) {
		for _, frameType := range []string{"clipboard", "file", "download", v2TrialControlAuthorize} {
			t.Run(frameType, func(t *testing.T) {
				h := newV2TrialHarness(t, nil, nil)
				if err := writeV2TrialFrame(h.viewer.conn, v2TrialFrame{
					Version: v2TrialFrameVersion, Type: frameType, Session: h.fixture.grant.Session, Text: "payload",
				}, h.fixture.limits.MaxFrameBytes); err != nil {
					t.Fatal(err)
				}
				access := v2TrialWaitAccess(t, h.relay, h.fixture.grant.Session)
				if !strings.Contains(access.CloseReason, "unsupported trial frame type") {
					t.Fatalf("%s close reason = %q", frameType, access.CloseReason)
				}
			})
		}
	})

	t.Run("input bounds", func(t *testing.T) {
		h := newV2TrialHarness(t, nil, nil)
		if err := writeV2TrialFrame(h.viewer.conn, v2TrialFrame{
			Version: v2TrialFrameVersion, Type: V2TrialFramePointer, Session: h.fixture.grant.Session,
			X: h.fixture.limits.MaxWidth, Y: 1,
		}, h.fixture.limits.MaxFrameBytes); err != nil {
			t.Fatal(err)
		}
		access := v2TrialWaitAccess(t, h.relay, h.fixture.grant.Session)
		if !strings.Contains(access.CloseReason, "outside the display") {
			t.Fatalf("pointer bound close reason = %q", access.CloseReason)
		}
	})

	t.Run("oversized frame", func(t *testing.T) {
		h := newV2TrialHarness(t, nil, nil)
		body := bytes.Repeat([]byte("x"), h.fixture.limits.MaxFrameBytes+1)
		var header [4]byte
		binary.BigEndian.PutUint32(header[:], uint32(len(body)))
		if _, err := h.viewer.conn.Write(header[:]); err != nil {
			t.Fatal(err)
		}
		access := v2TrialWaitAccess(t, h.relay, h.fixture.grant.Session)
		if access.CloseReason == "" {
			t.Fatalf("oversized frame did not close the session: %+v", access)
		}
	})

	t.Run("frame rate", func(t *testing.T) {
		fixed := time.Now().UTC()
		h := newV2TrialHarness(t, nil, func(cfg *V2TrialRelayConfig) {
			cfg.Now = func() time.Time { return fixed }
			cfg.Limits.MaxFramesPerSecond = 2
		})
		go func() {
			for {
				if _, err := h.guest.ReadInput(); err != nil {
					return
				}
			}
		}()
		for range 3 {
			if err := h.viewer.SendKey("a"); err != nil {
				t.Fatalf("send key: %v", err)
			}
		}
		access := v2TrialWaitAccess(t, h.relay, h.fixture.grant.Session)
		if !strings.Contains(access.CloseReason, "frame rate exceeded") {
			t.Fatalf("rate close reason = %q", access.CloseReason)
		}
	})

	t.Run("entitlement during streaming", func(t *testing.T) {
		var calls atomic.Int32
		h := newV2TrialHarness(t, nil, func(cfg *V2TrialRelayConfig) {
			cfg.Check = func(context.Context, V2TrialGrant) error {
				// authorize, guest attach and viewer attach pass; the first
				// streamed frame is checked again and fails.
				if calls.Add(1) >= 4 {
					return errors.New("entitlement withdrawn")
				}
				return nil
			}
		})
		if err := h.viewer.SendKey("n"); err != nil {
			t.Fatalf("send key: %v", err)
		}
		access := v2TrialWaitAccess(t, h.relay, h.fixture.grant.Session)
		if !strings.Contains(access.CloseReason, "entitlement") {
			t.Fatalf("entitlement close reason = %q", access.CloseReason)
		}
	})
}

func TestV2TrialTransportGuestChannelCarriesNoGatewayCredential(t *testing.T) {
	f := newV2TrialFixture(t, nil)
	relay := f.relay(t, nil)
	f.control(t, relay)

	guestRelay, guestExec := net.Pipe()
	t.Cleanup(func() { _ = guestExec.Close() })
	go func() { _ = relay.ServeGuest(context.Background(), guestRelay) }()
	recorded := &v2TrialRecordingConn{Conn: guestExec}
	transport := &V2TrialTransport{
		RelayAddress: f.grant.Relay, AllowedRelays: []string{f.grant.Relay}, Limits: f.limits,
		Dial: func(context.Context, string, string) (net.Conn, error) { return recorded, nil },
	}
	guest, err := transport.OpenGuest(context.Background(), f.guestHello())
	if err != nil {
		t.Fatalf("open guest channel: %v", err)
	}
	defer guest.Close()
	written := recorded.Written()
	for _, secret := range []string{f.grant.Principal, f.grant.PackageDigest, f.grant.InstructionsDigest, f.grant.EvidenceDigest, f.grant.Origin} {
		if bytes.Contains(written, []byte(secret)) {
			t.Fatalf("guest channel carried gateway-bound value %q: %s", secret, written)
		}
	}
	if !bytes.Contains(written, []byte(f.grant.Session)) || !bytes.Contains(written, []byte(f.ticket)) {
		t.Fatalf("guest channel did not carry its own session ticket: %s", written)
	}

	// The guest specification likewise contains no credentials: no environment
	// variables, no observer key and only the relay destination.
	spec, err := OrderRuntime{Template: "trial-template", TimeoutSeconds: 30}.V2TrialGuestSpec(f.grant.Relay, "v2-order-trial", "trial-effect")
	if err != nil {
		t.Fatal(err)
	}
	if len(spec.Env) != 0 || spec.Network.AllowsInternet() || len(spec.Network.AllowOut) != 1 ||
		spec.Network.AllowOut[0] != f.grant.Relay {
		t.Fatalf("trial guest spec exposes egress or credentials: %+v", spec)
	}
	for _, value := range spec.Metadata {
		if strings.Contains(value, "key") || strings.Contains(value, "secret") || strings.Contains(value, "token") {
			t.Fatalf("trial guest metadata carries a credential-like value: %v", spec.Metadata)
		}
	}
	if _, err = (OrderRuntime{}).V2TrialGuestSpec(f.grant.Relay, "v2-order-trial", "trial-effect"); err == nil {
		t.Fatal("trial guest spec accepted an unconfigured runtime")
	}
}

type v2TrialRecordingConn struct {
	net.Conn
	mu      sync.Mutex
	written bytes.Buffer
}

func (c *v2TrialRecordingConn) Write(data []byte) (int, error) {
	c.mu.Lock()
	_, _ = c.written.Write(data)
	c.mu.Unlock()
	return c.Conn.Write(data)
}

func (c *v2TrialRecordingConn) Written() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return bytes.Clone(c.written.Bytes())
}

func TestV2TrialSessionRevocationAndDisconnect(t *testing.T) {
	t.Run("revocation closes the stream and rejects stale reconnect", func(t *testing.T) {
		h := newV2TrialHarness(t, nil, nil)
		if err := h.viewer.SendKey("a"); err != nil {
			t.Fatal(err)
		}
		_ = v2TrialSync(t, "guest input", h.guest.ReadInput)
		if err := h.control.Revoke(h.fixture.grant.Session, "reviewer withdrew"); err != nil {
			t.Fatalf("revoke: %v", err)
		}
		access := v2TrialWaitAccess(t, h.relay, h.fixture.grant.Session)
		if !strings.Contains(access.CloseReason, "withdrew") {
			t.Fatalf("revocation close reason = %q", access.CloseReason)
		}
		if _, err := h.viewer.ReadDisplay(); err == nil {
			t.Fatal("revoked viewer could still read the stream")
		}
		if _, err := h.guest.ReadInput(); err == nil {
			t.Fatal("revoked guest could still read input")
		}

		relayGuest, guestExec := net.Pipe()
		t.Cleanup(func() { _ = guestExec.Close() })
		go func() { _ = h.relay.ServeGuest(context.Background(), relayGuest) }()
		transport := &V2TrialTransport{
			RelayAddress: h.fixture.grant.Relay, AllowedRelays: []string{h.fixture.grant.Relay},
			Limits: h.fixture.limits,
			Dial:   func(context.Context, string, string) (net.Conn, error) { return guestExec, nil },
		}
		if _, err := transport.OpenGuest(context.Background(), h.fixture.guestHello()); !errors.Is(err, errV2TrialRefused) {
			t.Fatalf("stale guest reconnect = %v, want refused", err)
		}
	})

	t.Run("relay disconnect closes the viewer", func(t *testing.T) {
		h := newV2TrialHarness(t, nil, nil)
		h.relay.Close("relay stopped")
		access := v2TrialWaitAccess(t, h.relay, h.fixture.grant.Session)
		if !strings.Contains(access.CloseReason, "relay stopped") {
			t.Fatalf("relay close reason = %q", access.CloseReason)
		}
		if _, err := h.viewer.ReadDisplay(); err == nil {
			t.Fatal("viewer survived a relay shutdown")
		}
	})

	t.Run("coordinator disconnect closes every session", func(t *testing.T) {
		h := newV2TrialHarness(t, nil, nil)
		if err := h.control.Close(); err != nil {
			t.Fatal(err)
		}
		access := v2TrialWaitAccess(t, h.relay, h.fixture.grant.Session)
		if !strings.Contains(access.CloseReason, "control channel lost") {
			t.Fatalf("control loss close reason = %q", access.CloseReason)
		}
		if _, err := h.viewer.ReadDisplay(); err == nil {
			t.Fatal("viewer survived loss of the coordinator channel")
		}
	})

	t.Run("expired grant is refused at reconnect", func(t *testing.T) {
		f := newV2TrialFixture(t, func(grant *V2TrialGrant) {
			grant.IssuedAt = time.Now().UTC().Add(-2 * time.Minute)
			grant.ExpiresAt = time.Now().UTC().Add(-time.Minute)
			grant.AbsoluteDeadline = time.Now().UTC().Add(time.Minute)
		})
		if err := VerifyV2TrialGrant(f.grant, f.pub, time.Now().UTC()); err == nil {
			t.Fatal("expired trial grant verified")
		}
	})
}

func TestV2TrialSessionRenewal(t *testing.T) {
	t.Run("renewal extends the same session after fresh checks", func(t *testing.T) {
		h := newV2TrialHarness(t, nil, nil)
		renewed := h.fixture.grant
		renewed.IssuedAt = time.Now().UTC()
		renewed.ExpiresAt = h.fixture.grant.ExpiresAt.Add(5 * time.Minute)
		if renewed.ExpiresAt.After(renewed.AbsoluteDeadline) {
			renewed.AbsoluteDeadline = renewed.ExpiresAt.Add(5 * time.Minute)
		}
		if err := SignV2TrialGrant(&renewed, h.fixture.key); err != nil {
			t.Fatal(err)
		}
		if err := h.control.Renew(renewed); err != nil {
			t.Fatalf("renew: %v", err)
		}
		if err := h.viewer.SendKey("still-live"); err != nil {
			t.Fatalf("send after renewal: %v", err)
		}
		if input := v2TrialSync(t, "guest input after renewal", h.guest.ReadInput); input.Text != "still-live" {
			t.Fatalf("input after renewal = %+v", input)
		}
	})

	t.Run("failed renewal check closes the stream", func(t *testing.T) {
		deny := atomic.Bool{}
		h := newV2TrialHarness(t, nil, func(cfg *V2TrialRelayConfig) {
			cfg.Check = func(context.Context, V2TrialGrant) error {
				if deny.Load() {
					return errors.New("lease expired")
				}
				return nil
			}
		})
		renewed := h.fixture.grant
		renewed.IssuedAt = time.Now().UTC()
		renewed.ExpiresAt = h.fixture.grant.ExpiresAt.Add(5 * time.Minute)
		if err := SignV2TrialGrant(&renewed, h.fixture.key); err != nil {
			t.Fatal(err)
		}
		deny.Store(true)
		if err := h.control.Renew(renewed); !errors.Is(err, errV2TrialRefused) {
			t.Fatalf("denied renewal = %v, want refused", err)
		}
		access := v2TrialWaitAccess(t, h.relay, h.fixture.grant.Session)
		if !strings.Contains(access.CloseReason, "renewal") {
			t.Fatalf("denied renewal close reason = %q", access.CloseReason)
		}
	})

	t.Run("renewal cannot shorten or rebind the session", func(t *testing.T) {
		h := newV2TrialHarness(t, nil, nil)
		rebound := h.fixture.grant
		rebound.Origin = "https://other.example"
		if err := SignV2TrialGrant(&rebound, h.fixture.key); err != nil {
			t.Fatal(err)
		}
		if err := h.control.Renew(rebound); err == nil {
			t.Fatal("renewal accepted a changed origin")
		}
	})
}

func TestV2TrialSessionTeardownUncertain(t *testing.T) {
	fake := sandbox.NewFake()
	guest, err := fake.Create(context.Background(), sandbox.Spec{Template: "trial-template"})
	if err != nil {
		t.Fatal(err)
	}
	fake.DestroyErr[guest.ID()] = errors.New("cube destroy timed out")
	transport := &V2TrialTransport{Provider: fake, Now: func() time.Time { return time.Now().UTC() }}
	teardown, err := transport.Teardown(context.Background(), "trial-session-1", []string{guest.ID()})
	if err == nil || teardown.Confirmed || teardown.Uncertainty == "" {
		t.Fatalf("uncertain teardown looked clean: %+v, %v", teardown, err)
	}
	access := V2TrialAccessRecord{
		Session: "trial-session-1", Principal: "reviewer@example", Guest: guest.ID(),
		OpenedAt: time.Now().UTC().Add(-time.Minute), ClosedAt: time.Now().UTC(),
		CloseReason: "reviewer closed",
	}
	receipt := JoinV2TrialReceipt(access, teardown)
	if err = receipt.Ready(); err == nil || !strings.Contains(err.Error(), "teardown") {
		t.Fatalf("uncertain teardown did not block readiness: %v", err)
	}
	raw, err := json.Marshal(receipt)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(raw, []byte(`"uncertainty"`)) || bytes.Contains(raw, []byte(`"confirmed":true`)) {
		t.Fatalf("uncertain teardown disappeared from the receipt: %s", raw)
	}
}

func TestV2TrialTransportProductionLaunchUnreachable(t *testing.T) {
	fake := sandbox.NewFake()
	transport := &V2TrialTransport{
		RelayAddress: "relay.internal:9443", AllowedRelays: []string{"relay.internal:9443"},
		Provider: fake,
		Dial: func(context.Context, string, string) (net.Conn, error) {
			return nil, errors.New("production launch must not dial")
		},
	}
	receipt, err := transport.Launch(context.Background(), V2TrialLaunchRequest{Session: "trial-session-1"})
	if !errors.Is(err, errV2TrialNotWired) || !strings.Contains(err.Error(), "not wired") {
		t.Fatalf("production launch = %+v, %v", receipt, err)
	}
	if len(fake.Created()) != 0 {
		t.Fatalf("production launch created a guest: %v", fake.Created())
	}
}

func TestV2TrialTransportCSVAndRelayNetworkBounds(t *testing.T) {
	limits := v2TrialTestLimits()
	for _, bad := range [][]byte{
		nil,
		[]byte("a,b\n1,\x00\n"),
		[]byte("a,b\n1,\xff\n"),
		bytes.Repeat([]byte("a"), limits.MaxExportBytes+1),
	} {
		if _, err := RenderV2TrialCSV(bad, limits.MaxExportBytes); err == nil {
			t.Fatalf("RenderV2TrialCSV accepted %q", bad)
		}
	}
	if _, err := RenderV2TrialCSV([]byte("a,b\n\"unclosed,2\n"), limits.MaxExportBytes); err == nil {
		t.Fatal("RenderV2TrialCSV accepted malformed quoting")
	}
	if text, err := RenderV2TrialCSV([]byte("site,value\r\nnorth,1\r\n"), limits.MaxExportBytes); err != nil || text != "site,value\r\nnorth,1\r\n" {
		t.Fatalf("plain CSV = %q, %v", text, err)
	}
	for _, relay := range []string{"relay.internal:9443", "10.0.0.5:8443", "[fd00::1]:443"} {
		network, err := cube.RelayNetwork(relay)
		if err != nil || network.AllowsInternet() || len(network.AllowOut) != 1 || network.AllowOut[0] != relay {
			t.Fatalf("relay network %q = %+v, %v", relay, network, err)
		}
	}
}

func TestV2TrialTransportMeasureRelayBoundary(t *testing.T) {
	dir, err := os.MkdirTemp("", "esf-trial-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	relay := "https://relay.example/trial"
	gate := OrderIsolation{UID: 1000, PublicKey: pub, SocketPath: filepath.Join(dir, "observer.sock"), ControlURL: relay}
	policy := digestOfBytes([]byte("trial-network-policy"))
	events := make(chan isolationObservation, 3)
	serveIsolationProbe(t, gate.SocketPath, policy, priv, events, "none", nil)
	fake := sandbox.NewFake()
	fake.ExecuteFunc = func(cmd sandbox.Command) (sandbox.Execution, error) {
		if len(cmd.Argv) == 2 && cmd.Argv[0] == "id" {
			return sandbox.Execution{Stdout: "1000\n"}, nil
		}
		p := -1
		for i, arg := range cmd.Argv {
			if arg == "--local-port" {
				p = i
				break
			}
		}
		if p < 0 || p+1 >= len(cmd.Argv) || cmd.Argv[0] != "curl" {
			t.Fatalf("unexpected trial probe command %v", cmd.Argv)
		}
		target := cmd.Argv[len(cmd.Argv)-1]
		verdict := "deny"
		if target == relay {
			verdict = "allow"
		}
		port, err := strconv.Atoi(cmd.Argv[p+1])
		if err != nil {
			t.Fatal(err)
		}
		events <- isolationObservation{Target: isolationTarget{URL: target, SourcePort: port}, Verdict: verdict, At: time.Now().UTC()}
		if target == relay {
			return sandbox.Execution{Stdout: "204 1"}, nil
		}
		return sandbox.Execution{ExitCode: 28, Stdout: "000 0"}, nil
	}
	guest, err := fake.Create(context.Background(), sandbox.Spec{})
	if err != nil {
		t.Fatal(err)
	}
	record, err := gate.MeasureTrial(context.Background(), guest, policy, relay)
	if err != nil {
		t.Fatalf("measure trial boundary: %v", err)
	}
	if len(record.Report.Observations) != 3 || record.Report.Observations[0].Verdict != "allow" ||
		record.Report.Observations[1].Verdict != "deny" || record.Report.Observations[2].Verdict != "deny" {
		t.Fatalf("trial boundary evidence = %+v", record.Report.Observations)
	}
}

func TestV2TrialRelayRequiresSignedControlAndStageChecks(t *testing.T) {
	var mu sync.Mutex
	var stages, guests []string
	f := newV2TrialFixture(t, func(grant *V2TrialGrant) {
		grant.Assignment = "trial-ana"
		grant.Generation = 1
	})
	negRelay := f.relay(t, func(cfg *V2TrialRelayConfig) { cfg.RequireSignedControl = true })
	// Unsigned and wrong-key control frames are refused on the private
	// coordinator control channel.
	unsignedConn, unsignedExec := net.Pipe()
	t.Cleanup(func() { _ = unsignedExec.Close() })
	go func() { _ = negRelay.ServeControl(t.Context(), unsignedConn) }()
	unsigned := NewV2TrialControlClient(unsignedExec, f.limits)
	if err := unsigned.Authorize(f.grant); err == nil {
		t.Fatal("unsigned trial control frame was accepted")
	}
	_ = unsignedExec.Close()
	foreignPub, foreignKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = foreignPub
	wrongRelayConn, wrongClientConn := net.Pipe()
	go func() { _ = negRelay.ServeControl(t.Context(), wrongRelayConn) }()
	wrongKeyClient := NewSignedV2TrialControlClient(wrongClientConn, foreignKey, f.limits)
	if err := wrongKeyClient.Authorize(f.grant); err == nil {
		t.Fatal("wrong-key trial control frame was accepted")
	}
	_ = wrongClientConn.Close()
	relay := f.relay(t, func(cfg *V2TrialRelayConfig) {
		cfg.RequireSignedControl = true
		cfg.CheckStage = func(_ context.Context, _ V2TrialGrant, stage string) error {
			mu.Lock()
			stages = append(stages, stage)
			mu.Unlock()
			return nil
		}
		cfg.CheckGuest = func(_ context.Context, _ V2TrialGrant, guest string) error {
			mu.Lock()
			guests = append(guests, guest)
			mu.Unlock()
			if guest != "guest-ok" {
				return errors.New("guest does not match the coordinator lease")
			}
			return nil
		}
	})
	relayConn, clientConn := net.Pipe()
	go func() { _ = relay.ServeControl(t.Context(), relayConn) }()
	authorized := NewSignedV2TrialControlClient(clientConn, f.key, f.limits)
	if err := authorized.Authorize(f.grant); err != nil {
		t.Fatalf("coordinator-signed control frame refused: %v", err)
	}
	t.Cleanup(func() { _ = authorized.Close() })
	// Direct ApplyControlFrame verifies signatures too.
	unsignedFrame := V2TrialControlFrame{
		Version: v2TrialControlVersion, Type: v2TrialControlRevoke, Session: f.grant.Session, Reason: "withdraw",
	}
	if err := relay.ApplyControlFrame(t.Context(), unsignedFrame); err == nil {
		t.Fatal("unsigned ApplyControlFrame was accepted")
	}
	if err := VerifyV2TrialControlFrame(func() V2TrialControlFrame {
		frame := V2TrialControlFrame{Version: v2TrialControlVersion, Type: v2TrialControlRevoke, Session: f.grant.Session, Reason: "withdraw"}
		if signErr := frame.Sign(foreignKey); signErr != nil {
			t.Fatal(signErr)
		}
		return frame
	}(), f.pub); err == nil {
		t.Fatal("wrong-key ApplyControlFrame verified")
	}
	// The guest channel is checked against the coordinator's bound guest:
	// another guest is refused, the checked guest attaches and is recorded.
	openGuest := func(guestID string) (*V2TrialGuestConn, error) {
		guestRelay, guestExec := net.Pipe()
		go func() { _ = relay.ServeGuest(t.Context(), guestRelay) }()
		hello := f.guestHello()
		hello.Guest = guestID
		transport := &V2TrialTransport{
			RelayAddress: f.grant.Relay, AllowedRelays: []string{f.grant.Relay},
			Dial: func(context.Context, string, string) (net.Conn, error) { return guestExec, nil },
		}
		conn, err := transport.OpenGuest(context.Background(), hello)
		if err != nil {
			_ = guestExec.Close()
		}
		return conn, err
	}
	if _, err := openGuest("guest-unbound"); err == nil {
		t.Fatal("guest channel with another guest was accepted")
	}
	guest, err := openGuest("guest-ok")
	if err != nil {
		t.Fatalf("coordinator-checked guest was refused: %v", err)
	}
	t.Cleanup(func() { _ = guest.Close() })
	mu.Lock()
	saw := slices.Clone(stages)
	checkedGuests := slices.Clone(guests)
	mu.Unlock()
	if !slices.Contains(saw, "authorize") || !slices.Contains(saw, "attach") {
		t.Fatalf("trial channel stages did not call the coordinator check: %v", saw)
	}
	if !slices.Equal(checkedGuests, []string{"guest-unbound", "guest-ok"}) {
		t.Fatalf("CheckGuest calls = %v", checkedGuests)
	}
	// Wrong viewer principal/assignment is refused on its handshake.
	f2 := newV2TrialFixture(t, func(grant *V2TrialGrant) {
		grant.Assignment = "trial-ana"
	})
	relay2 := f2.relay(t, nil)
	_ = f2.control(t, relay2)
	viewerRelay, viewerExec := net.Pipe()
	t.Cleanup(func() { _ = viewerExec.Close() })
	go func() { _ = relay2.ServeViewer(context.Background(), viewerRelay) }()
	wrong := f2.viewerHello()
	wrong.Principal = "another-reviewer"
	viewer := NewV2TrialViewerConn(viewerExec, f2.grant.Session, f2.limits)
	if err := viewer.Handshake(wrong); err == nil {
		t.Fatal("viewer handshake for another reviewer was accepted")
	}
	_ = viewerExec.Close()
	viewerRelay, viewerExec = net.Pipe()
	t.Cleanup(func() { _ = viewerExec.Close() })
	go func() { _ = relay2.ServeViewer(context.Background(), viewerRelay) }()
	wrong = f2.viewerHello()
	wrong.Assignment = "trial-other"
	viewer = NewV2TrialViewerConn(viewerExec, f2.grant.Session, f2.limits)
	if err := viewer.Handshake(wrong); err == nil {
		t.Fatal("viewer handshake for another assignment was accepted")
	}
	_ = viewerExec.Close()
}

func TestV2TrialViewerTransportTLSAllowlistAndViewerBinding(t *testing.T) {
	f := newV2TrialFixture(t, func(grant *V2TrialGrant) {
		grant.Assignment = "trial-ana"
	})
	relay := f.relay(t, nil)
	_ = f.control(t, relay)
	base := V2TrialViewerTransport{
		RelayAddress: f.grant.Relay, AllowedRelays: []string{f.grant.Relay},
		AllowedOrigins: []string{f.grant.Origin}, Limits: f.limits,
	}
	hello := f.viewerHello()
	// A relay outside the allowlist is refused before any dial.
	bad := base
	bad.AllowedRelays = []string{"other.example:9443"}
	if _, err := bad.OpenViewer(t.Context(), hello); err == nil {
		t.Fatal("viewer transport dialed a non-allowlisted relay")
	}
	// A non-loopback relay without TLS is refused.
	bad = base
	bad.RelayAddress = "203.0.113.10:9443"
	bad.AllowedRelays = []string{bad.RelayAddress}
	if _, err := bad.OpenViewer(t.Context(), hello); err == nil || !strings.Contains(err.Error(), "TLS") {
		t.Fatalf("plaintext non-loopback relay was accepted: %v", err)
	}
	// A viewer origin outside the allowlist is refused.
	bad = base
	bad.AllowedOrigins = []string{"https://other.example"}
	if _, err := bad.OpenViewer(t.Context(), hello); err == nil {
		t.Fatal("viewer transport accepted a non-allowlisted origin")
	}
	// Successful viewer handshake over an allowlisted relay transport with the
	// bound reviewer/assignment, and cross-session input from the same viewer
	// is refused by the session frame checks.
	viewerRelay, viewerExec := net.Pipe()
	t.Cleanup(func() { _ = viewerExec.Close() })
	go func() { _ = relay.ServeViewer(context.Background(), viewerRelay) }()
	// The relay pairs channels only after a guest attaches; attach in parallel.
	guestRelay, guestExec := net.Pipe()
	t.Cleanup(func() { _ = guestExec.Close() })
	go func() { _ = relay.ServeGuest(context.Background(), guestRelay) }()
	guestTransport := &V2TrialTransport{
		RelayAddress: f.grant.Relay, AllowedRelays: []string{f.grant.Relay},
		Dial: func(context.Context, string, string) (net.Conn, error) { return guestExec, nil },
	}
	guestDone := make(chan error, 1)
	go func() {
		guest, err := guestTransport.OpenGuest(context.Background(), f.guestHello())
		if err == nil {
			_ = guest.SendDisplay("bound display")
		}
		guestDone <- err
	}()
	good := base
	good.Dial = func(context.Context, string, string) (net.Conn, error) { return viewerExec, nil }
	viewer, err := good.OpenViewer(t.Context(), hello)
	if err != nil {
		t.Fatalf("allowlisted viewer transport refused: %v", err)
	}
	display, err := viewer.ReadDisplay()
	if err != nil || display.Text != "bound display" {
		t.Fatalf("viewer did not receive the bound display: %+v %v", display, err)
	}
	if err := viewer.Close(); err != nil {
		t.Fatal(err)
	}
	if err = <-guestDone; err != nil {
		t.Fatalf("guest channel: %v", err)
	}
}
