package factory

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mitkox/esf/internal/evidence"
)

func trialGuestTestPins(t *testing.T) V2TrialGuestPins {
	t.Helper()
	client := OrderV2ProgramPin{Path: "/opt/esf/trial-client", Digest: digestOfBytes([]byte("trial-client"))}
	browser := OrderV2ProgramPin{Path: "/opt/esf/trial-browser", Digest: digestOfBytes([]byte("trial-browser"))}
	return V2TrialGuestPins{
		Template: "trial-template", TimeoutSeconds: 60, AllowOut: []string{"relay.example:9443"},
		Origin: "https://viewer.example", IdleSeconds: 30, MaxMinutes: 15,
		AllowedInputs: []string{digestOfBytes([]byte("approved-input"))},
		Fixtures:      []string{"fixture-page"},
		Client:        client, Browser: browser,
		Immutable: []OrderV2ProgramPin{client, browser},
		Verification: OrderV2ProfileTrialVerification{
			VerifyDigests: true, RequireCleanup: true, RequireSignedUsage: true, MaxSessions: 2,
		},
	}
}

func trialGuestTestPrograms(pins V2TrialGuestPins) map[string][]byte {
	programs := map[string][]byte{
		pins.Client.Path:  []byte("trial-client"),
		pins.Browser.Path: []byte("trial-browser"),
	}
	return programs
}

func trialGuestTestManifest(t *testing.T, pins V2TrialGuestPins) V2TrialGuestManifest {
	t.Helper()
	now := time.Now().UTC()
	return V2TrialGuestManifest{
		Schema: V2TrialGuestManifestSchema, Session: "session-1", Guest: "guest-1",
		Relay: "relay.example:9443", RelayTLS: true, Ticket: "ticket-one-time-secret",
		Fixture: pins.Fixtures[0], Origin: pins.Origin,
		PackageDigest:      digestOfBytes([]byte("package-bytes")),
		InstructionsDigest: digestOfBytes([]byte("instructions-bytes")),
		EvidenceDigest:     digestOfBytes([]byte("evidence-bytes")),
		AllowedInputs:      []string{pins.AllowedInputs[0]},
		Limits:             defaultV2TrialLimits(),
		ClientPath:         pins.Client.Path, BrowserPath: pins.Browser.Path,
		PackagePath: v2TrialPackagePath, InstructionsPath: v2TrialInstructionsPath,
		IssuedAt: now, ExpiresAt: now.Add(10 * time.Minute), AbsoluteDeadline: now.Add(15 * time.Minute),
		IdleSeconds: 30,
	}
}

func newTrialGuestTestSandbox(t *testing.T, template string, programs map[string][]byte) *trialWorkerGuest {
	t.Helper()
	root := t.TempDir()
	copy := make(map[string][]byte, len(programs))
	for path, data := range programs {
		copy[path] = bytes.Clone(data)
	}
	return &trialWorkerGuest{root: root, template: template, programs: copy}
}

func TestV2TrialGuestPinsAndTemplateContract(t *testing.T) {
	pins := trialGuestTestPins(t)
	if err := pins.validate(); err != nil {
		t.Fatalf("valid trial guest pins refused: %v", err)
	}
	guest := newTrialGuestTestSandbox(t, pins.Template, trialGuestTestPrograms(pins))
	if err := VerifyV2TrialGuestPins(t.Context(), guest, pins); err != nil {
		t.Fatalf("pinned guest template refused: %v", err)
	}
	for _, tc := range []struct {
		name   string
		mutate func(*trialWorkerGuest)
	}{
		{"missing client", func(g *trialWorkerGuest) { delete(g.programs, pins.Client.Path) }},
		{"mismatched browser digest", func(g *trialWorkerGuest) { g.programs[pins.Browser.Path] = []byte("substituted") }},
		{"wrong template", func(g *trialWorkerGuest) { g.template = "other-template" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := newTrialGuestTestSandbox(t, pins.Template, trialGuestTestPrograms(pins))
			tc.mutate(bad)
			if err := VerifyV2TrialGuestPins(t.Context(), bad, pins); err == nil {
				t.Fatalf("unpinned guest %s accepted", tc.name)
			}
		})
	}
	// The profile-derived contract must keep every immutable client/browser pin.
	if _, _, err := v2TrialPinsFromProfile(func() OrderV2Profile {
		profile := v2ProfileDocument(t, filepath.Join(t.TempDir(), "trial.md"), map[string]string{})
		profile.Trial.Immutable = profile.Trial.Immutable[:2]
		return profile
	}()); err == nil {
		t.Fatal("profile trial contract without client/browser pins was accepted")
	}
}

func TestV2TrialGuestManifestIsBoundedAndSecretFree(t *testing.T) {
	pins := trialGuestTestPins(t)
	manifest := trialGuestTestManifest(t, pins)
	if err := manifest.validate(); err != nil {
		t.Fatalf("valid guest manifest refused: %v", err)
	}
	guest := newTrialGuestTestSandbox(t, pins.Template, trialGuestTestPrograms(pins))
	digest, err := writeV2TrialGuestManifest(t.Context(), guest, manifest)
	if err != nil || !orderV2QualifDigest(digest) {
		t.Fatalf("write guest manifest: %s %v", digest, err)
	}
	raw, err := guest.ReadFile(t.Context(), V2TrialGuestManifestPath)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(filepath.Join(guest.root, V2TrialGuestManifestPath))
	if err != nil || info.Mode().Perm()&0077 != 0 {
		t.Fatalf("guest manifest is not owner-only: %+v %v", info, err)
	}
	var decoded map[string]any
	if err = json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	forbiddenFields := []string{"grant", "reviewer", "journal_key", "gateway_key", "model_secret", "principal", "assignment", "policy"}
	for field := range decoded {
		for _, forbidden := range forbiddenFields {
			if strings.Contains(strings.ToLower(field), forbidden) {
				t.Fatalf("guest manifest exposes forbidden field %q", field)
			}
		}
	}
	for _, forbidden := range []string{"SigningKey", "journal", "reviewer-grant", "gw-intake-secret", "model-api-key"} {
		if strings.Contains(string(raw), forbidden) {
			t.Fatalf("guest manifest carries forbidden content %q", forbidden)
		}
	}
	// Invalid manifests fail closed before any file is written into the guest.
	for _, tc := range []struct {
		name   string
		mutate func(*V2TrialGuestManifest)
	}{
		{"non-loopback plaintext relay", func(m *V2TrialGuestManifest) { m.RelayTLS = false }},
		{"loopback origin", func(m *V2TrialGuestManifest) { m.Origin = "http://viewer.example" }},
		{"missing ticket", func(m *V2TrialGuestManifest) { m.Ticket = "" }},
		{"missing fixture reference", func(m *V2TrialGuestManifest) { m.Fixture = "" }},
		{"wrong package path", func(m *V2TrialGuestManifest) { m.PackagePath = "/tmp/package.bin" }},
		{"expired window", func(m *V2TrialGuestManifest) { m.ExpiresAt = m.IssuedAt.Add(-time.Minute) }},
		{"missing limits", func(m *V2TrialGuestManifest) { m.Limits = V2TrialLimits{} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := trialGuestTestManifest(t, pins)
			tc.mutate(&bad)
			if err := bad.validate(); err == nil {
				t.Fatalf("invalid guest manifest %s accepted", tc.name)
			}
		})
	}
}

func TestV2TrialGuestClientFramedDisplayInputExport(t *testing.T) {
	f := newV2TrialFixture(t, func(grant *V2TrialGrant) {
		grant.Assignment = "trial-ana"
	})
	relay := f.relay(t, nil)
	control := f.control(t, relay)
	guestRelay, guestExec := net.Pipe()
	viewerRelay, viewerExec := net.Pipe()
	t.Cleanup(func() { _ = guestExec.Close(); _ = viewerExec.Close() })
	go func() { _ = relay.ServeGuest(context.Background(), guestRelay) }()
	go func() { _ = relay.ServeViewer(context.Background(), viewerRelay) }()
	transport := &V2TrialTransport{
		RelayAddress: f.grant.Relay, AllowedRelays: []string{f.grant.Relay},
		Dial: func(context.Context, string, string) (net.Conn, error) { return guestExec, nil },
	}
	viewer := NewV2TrialViewerConn(viewerExec, f.grant.Session, f.limits)
	if err := viewer.Handshake(f.viewerHello()); err != nil {
		t.Fatal(err)
	}
	manifest := V2TrialGuestManifest{
		Schema: V2TrialGuestManifestSchema, Session: f.grant.Session, Guest: f.grant.Guests[0],
		Relay: f.grant.Relay, RelayTLS: true, Ticket: f.ticket, Fixture: f.grant.Fixtures[0],
		Origin: f.grant.Origin, PackageDigest: f.grant.PackageDigest,
		InstructionsDigest: f.grant.InstructionsDigest, EvidenceDigest: f.grant.EvidenceDigest,
		AllowedInputs: []string{digestOfBytes([]byte("approved"))}, Limits: f.limits,
		ClientPath: "/opt/esf/trial-client", BrowserPath: "/opt/esf/trial-browser",
		PackagePath: v2TrialPackagePath, InstructionsPath: v2TrialInstructionsPath,
		IssuedAt: f.now, ExpiresAt: f.now.Add(5 * time.Minute), AbsoluteDeadline: f.now.Add(10 * time.Minute),
		IdleSeconds: 60,
	}
	if err := manifest.validate(); err != nil {
		t.Fatal(err)
	}
	inputs := make(chan V2TrialInput, 4)
	client := &V2TrialGuestClient{
		Transport: transport, DisplayText: "candidate north rows", ExportCSV: []byte("site,value\r\nnorth,1\r\n"),
		MaxFrames: 2, OnInput: func(input V2TrialInput) { inputs <- input },
	}
	clientCtx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- client.Run(clientCtx, manifest) }()
	display, err := viewer.ReadDisplay()
	if err != nil || display.Type != V2TrialFrameDisplay || display.Text != "candidate north rows" {
		t.Fatalf("viewer display frame: %+v %v", display, err)
	}
	export, err := viewer.ReadDisplay()
	if err != nil || export.Type != V2TrialFrameExport || !strings.Contains(export.Text, "north,1") {
		t.Fatalf("viewer export frame: %+v %v", export, err)
	}
	if err := viewer.SendKey("q"); err != nil {
		t.Fatal(err)
	}
	if err := viewer.SendPointer(10, 20); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		select {
		case input := <-inputs:
			if input.Type != V2TrialFrameKey && input.Type != V2TrialFramePointer {
				t.Fatalf("unexpected guest input: %+v", input)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("guest client did not receive framed input")
		}
	}
	for range 2 {
		echo, err := viewer.ReadDisplay()
		if err != nil || echo.Type != V2TrialFrameDisplay || !strings.HasPrefix(echo.Text, "input ") {
			t.Fatalf("guest input acknowledgement frame: %+v %v", echo, err)
		}
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("guest client did not stop")
	}
	_ = control.Close()
}

func TestV2TrialGuestClientRefusesUnsafeRelay(t *testing.T) {
	manifest := V2TrialGuestManifest{
		Schema: V2TrialGuestManifestSchema, Session: "session-1", Guest: "guest-1",
		Relay: "relay.example:9443", RelayTLS: true, Ticket: "ticket",
		Fixture: "fixture", Origin: "https://viewer.example",
		PackageDigest: digestOfBytes([]byte("p")), InstructionsDigest: digestOfBytes([]byte("i")),
		EvidenceDigest: digestOfBytes([]byte("e")), AllowedInputs: []string{digestOfBytes([]byte("a"))},
		Limits: defaultV2TrialLimits(), ClientPath: "/opt/c", BrowserPath: "/opt/b",
		PackagePath: v2TrialPackagePath, InstructionsPath: v2TrialInstructionsPath,
		IssuedAt: time.Now().UTC(), ExpiresAt: time.Now().UTC().Add(5 * time.Minute),
		AbsoluteDeadline: time.Now().UTC().Add(10 * time.Minute), IdleSeconds: 30,
	}
	transport := &V2TrialTransport{RelayAddress: "relay.example:9443", AllowedRelays: []string{"relay.example:9443"}}
	client := &V2TrialGuestClient{Transport: transport}
	bad := manifest
	bad.Relay = "other.example:9443"
	if err := client.Run(context.Background(), bad); err == nil {
		t.Fatal("guest client accepted a relay differing from its transport pin")
	}
	// The evidence package contract binds trial inputs separately from proof.
	_ = evidence.OrderKindTrialV2
	_ = errors.New
}
