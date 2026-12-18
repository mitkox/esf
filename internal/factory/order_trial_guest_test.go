package factory

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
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

const trialIdentityFixture = "trialpw"

func TestV2TrialGuestIdentityAndEnvironmentTransfer(t *testing.T) {
	pins := trialGuestTestPins(t)
	identity := OrderV2ProfileTrialIdentity{
		Username: "trial-viewer-1", Password: trialIdentityFixture, Role: "viewer",
		Realm: "indos", ClientID: "indos-trial", TTLSeconds: 300,
	}
	identityBytes, err := identity.payload()
	if err != nil {
		t.Fatal(err)
	}
	identityDigest := digestOfBytes(identityBytes)
	envBytes := []byte(`{"schema":"esf/order/environment/v2","database":{"endpoint":"db.lab.example:5432"},"ca_pem":"lab-ca"}`)
	envDigest := digestOfBytes(envBytes)
	envPin := V2TrialEnvironmentFile{Path: V2EnvironmentManifestPath, Digest: envDigest}
	pins.IdentityDigest = identityDigest
	pins.Environment = []V2TrialEnvironmentFile{envPin}
	if err := pins.validate(); err != nil {
		t.Fatalf("valid identity/environment pins refused: %v", err)
	}

	manifest := trialGuestTestManifest(t, pins)
	manifest.IdentityPath = V2TrialIdentityPath
	manifest.IdentityDigest = identityDigest
	manifest.IdentityExpiresAt = manifest.IssuedAt.Add(5 * time.Minute)
	manifest.EnvironmentPath = envPin.Path
	manifest.EnvironmentDigest = envPin.Digest
	manifest.EnvironmentFiles = []V2TrialEnvironmentFile{envPin}
	if err := manifest.validate(); err != nil {
		t.Fatalf("valid identity/environment manifest refused: %v", err)
	}
	raw, _ := json.Marshal(manifest)
	if strings.Contains(string(raw), identity.Password) {
		t.Fatal("trial guest manifest exposes the test identity password")
	}
	guest := newTrialGuestTestSandbox(t, pins.Template, trialGuestTestPrograms(pins))
	if err := installV2TrialIdentity(t.Context(), guest, identityBytes, identityDigest); err != nil {
		t.Fatalf("install trial identity: %v", err)
	}
	if err := installV2TrialEnvironment(t.Context(), guest, pins.Environment, map[string][]byte{envDigest: envBytes}); err != nil {
		t.Fatalf("install trial environment: %v", err)
	}
	if err := verifyV2TrialGuestBindings(t.Context(), guest, manifest); err != nil {
		t.Fatalf("verify trial guest bindings: %v", err)
	}

	// Tampered, missing and unpinned identity or environment bytes fail closed.
	if err := installV2TrialIdentity(t.Context(), guest, append(bytes.Clone(identityBytes), ' '), identityDigest); err == nil {
		t.Fatal("tampered trial identity accepted")
	}
	if err := installV2TrialEnvironment(t.Context(), guest, pins.Environment, nil); err == nil {
		t.Fatal("missing trial environment accepted")
	}
	if err := installV2TrialEnvironment(t.Context(), guest, pins.Environment, map[string][]byte{
		envDigest: append(bytes.Clone(envBytes), ' '),
	}); err == nil {
		t.Fatal("tampered trial environment accepted")
	}
	// Valid pinned bytes plus an extra unpinned data entry exercises the
	// unpinned-data guard rather than failing earlier on the pinned digest.
	if err := installV2TrialEnvironment(t.Context(), guest, pins.Environment, map[string][]byte{
		envDigest: envBytes, digestOfBytes([]byte("other")): []byte("other"),
	}); err == nil || !strings.Contains(err.Error(), "unpinned") {
		t.Fatalf("unpinned trial environment accepted = %v", err)
	}
	if err := guest.WriteFile(t.Context(), V2TrialIdentityPath, []byte("substituted")); err != nil {
		t.Fatal(err)
	}
	if err := verifyV2TrialGuestBindings(t.Context(), guest, manifest); err == nil {
		t.Fatal("tampered guest identity file passed pre-harness verification")
	}

	for _, tc := range []struct {
		name   string
		mutate func(*V2TrialGuestManifest)
	}{
		{"identity without path", func(m *V2TrialGuestManifest) { m.IdentityPath = "" }},
		{"identity wrong path", func(m *V2TrialGuestManifest) { m.IdentityPath = "/tmp/identity.json" }},
		{"identity digest missing", func(m *V2TrialGuestManifest) { m.IdentityDigest = "" }},
		{"identity expiry beyond trial", func(m *V2TrialGuestManifest) { m.IdentityExpiresAt = m.ExpiresAt.Add(time.Minute) }},
		{"environment path escapes", func(m *V2TrialGuestManifest) {
			m.EnvironmentPath = "/etc/passwd"
			m.EnvironmentFiles[0].Path = "/etc/passwd"
		}},
		{"environment digest mismatch", func(m *V2TrialGuestManifest) { m.EnvironmentDigest = digestOfBytes([]byte("other")) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := trialGuestTestManifest(t, pins)
			bad.IdentityPath = V2TrialIdentityPath
			bad.IdentityDigest = identityDigest
			bad.IdentityExpiresAt = bad.IssuedAt.Add(5 * time.Minute)
			bad.EnvironmentPath = envPin.Path
			bad.EnvironmentDigest = envPin.Digest
			bad.EnvironmentFiles = []V2TrialEnvironmentFile{envPin}
			tc.mutate(&bad)
			if err := bad.validate(); err == nil {
				t.Fatalf("invalid trial guest manifest %s accepted", tc.name)
			}
		})
	}
	for name, mutate := range map[string]func(*V2TrialGuestPins){
		"identity digest": func(p *V2TrialGuestPins) { p.IdentityDigest = "not-a-digest" },
		"env path":        func(p *V2TrialGuestPins) { p.Environment[0].Path = "/run/esf/trial/elsewhere.json" },
		"env digest":      func(p *V2TrialGuestPins) { p.Environment[0].Digest = "bad" },
	} {
		bad := pins
		bad.Environment = slices.Clone(pins.Environment)
		bad.Environment[0] = envPin
		mutate(&bad)
		if err := bad.validate(); err == nil {
			t.Fatalf("invalid trial guest pins %s accepted", name)
		}
	}

	// The worker-level binding validator refuses valid pinned bytes plus an
	// extra unpinned environment entry as well.
	workerPins := pins
	workerPins.IdentityDigest = ""
	worker := &V2TrialWorker{
		Job:         V2TrialJob{Pins: workerPins},
		Environment: map[string][]byte{envDigest: envBytes, digestOfBytes([]byte("other")): []byte("other")},
	}
	if err := worker.validateGuestBindings(); err == nil || !strings.Contains(err.Error(), "unpinned") {
		t.Fatalf("worker accepted unpinned environment data = %v", err)
	}
}
