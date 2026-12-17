package factory

// V2 reviewer trial guest contract. The verification worker verifies the
// profile-pinned guest-side trial browser/client inside the disposable guest,
// installs the exact candidate and trial instructions, writes a bounded
// owner-only launch manifest with no reviewer or coordinator secret, and starts
// the pinned runtime against the candidate UI. The guest client opens only the
// outbound ticket-authenticated relay channel and exchanges the framed
// display/input/export protocol.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/mitkox/esf/internal/sandbox"
)

const (
	V2TrialGuestManifestSchema = "esf/order/trial/guest-manifest/v2"
	V2TrialGuestManifestPath   = "/run/esf/trial/manifest.json"
	v2TrialGuestManifestMax    = 256 << 10
)

// V2TrialGuestPins is the profile-derived guest template contract and the pins
// of the immutable guest-side trial browser/client runtime.
type V2TrialGuestPins struct {
	Template       string                          `json:"template"`
	TimeoutSeconds int                             `json:"timeout_seconds"`
	AllowOut       []string                        `json:"allow_out"`
	Origin         string                          `json:"origin"`
	IdleSeconds    int                             `json:"idle_seconds"`
	MaxMinutes     int                             `json:"max_minutes"`
	AllowedInputs  []string                        `json:"allowed_inputs"`
	Fixtures       []string                        `json:"fixtures"`
	Client         OrderV2ProgramPin               `json:"client"`
	Browser        OrderV2ProgramPin               `json:"browser"`
	Immutable      []OrderV2ProgramPin             `json:"immutable"`
	Verification   OrderV2ProfileTrialVerification `json:"verification"`
}

func (p V2TrialGuestPins) validate() error {
	if strings.TrimSpace(p.Template) == "" || len(p.Template) > 256 || strings.TrimSpace(p.Template) != p.Template ||
		strings.ContainsAny(p.Template, " \t\r\n\x00") {
		return errors.New("trial guest template pin is missing or invalid")
	}
	if p.TimeoutSeconds < 1 || p.TimeoutSeconds > 7200 {
		return errors.New("trial guest timeout pin is invalid")
	}
	if len(p.AllowOut) == 0 {
		return errors.New("trial guest needs an allowlisted outbound destination")
	}
	for _, dest := range p.AllowOut {
		if strings.TrimSpace(dest) == "" || len(dest) > 256 || strings.TrimSpace(dest) != dest ||
			strings.ContainsAny(dest, " \t\r\n\x00") {
			return errors.New("trial guest outbound allowlist is invalid")
		}
	}
	if origin, err := v2TrialOrigin(p.Origin); err != nil || origin != p.Origin {
		return errors.New("trial guest origin pin is invalid")
	}
	if p.IdleSeconds < 1 || p.IdleSeconds > p.TimeoutSeconds || p.IdleSeconds > 3600 {
		return errors.New("trial guest idle limit is invalid")
	}
	if p.MaxMinutes < 1 || p.MaxMinutes > v2TrialMaxMinutes {
		return errors.New("trial guest session limit is invalid")
	}
	if len(p.AllowedInputs) == 0 || len(p.AllowedInputs) > v2TrialMaxInputs {
		return errors.New("trial guest needs a bounded approved input set")
	}
	for _, input := range p.AllowedInputs {
		if !evidenceDigestShapePattern.MatchString(input) {
			return errors.New("trial guest approved input is not pinned")
		}
	}
	fixtures, err := v2TrialRefs(p.Fixtures, v2TrialMaxFixtures, "fixture")
	if err != nil || len(fixtures) != len(p.Fixtures) {
		return errors.New("trial guest fixtures are invalid")
	}
	if err := p.Client.pinnedProgram(); err != nil {
		return fmt.Errorf("trial guest client pin: %w", err)
	}
	if err := p.Browser.pinnedProgram(); err != nil {
		return fmt.Errorf("trial guest browser pin: %w", err)
	}
	immutable := map[string]string{}
	for _, pin := range p.Immutable {
		if err := pin.pinnedProgram(); err != nil {
			return fmt.Errorf("trial guest immutable pin: %w", err)
		}
		if prior, ok := immutable[pin.Path]; ok {
			if prior != pin.Digest {
				return errors.New("trial guest immutable pin repeats another digest")
			}
			continue
		}
		immutable[pin.Path] = pin.Digest
	}
	if digest := immutable[p.Client.Path]; digest != p.Client.Digest {
		return errors.New("trial guest template does not pin the guest-side trial client")
	}
	if digest := immutable[p.Browser.Path]; digest != p.Browser.Digest {
		return errors.New("trial guest template does not pin the guest-side trial browser")
	}
	v := p.Verification
	if !v.VerifyDigests || !v.RequireCleanup || !v.RequireSignedUsage || v.MaxSessions < 1 || v.MaxSessions > 16 {
		return errors.New("trial guest verification contract is incomplete")
	}
	return nil
}

// v2TrialPinsFromProfile derives the trial guest contract from the validated
// profile. The profile remains the sole source of truth for the pins.
func v2TrialPinsFromProfile(profile OrderV2Profile) (V2TrialGuestPins, []byte, error) {
	if err := profile.ValidateTrialContract(); err != nil {
		return V2TrialGuestPins{}, nil, err
	}
	instructions, err := profile.TrialInstructions()
	if err != nil {
		return V2TrialGuestPins{}, nil, err
	}
	t := profile.Trial
	pins := V2TrialGuestPins{
		Template: t.Template, TimeoutSeconds: t.TimeoutSeconds, AllowOut: slices.Clone(t.AllowOut),
		Origin: t.Origin, IdleSeconds: t.IdleSeconds, MaxMinutes: t.MaxMinutes,
		AllowedInputs: slices.Clone(t.AllowedInputs), Fixtures: slices.Clone(t.Fixtures),
		Client: profile.Programs.TrialClient, Browser: profile.Programs.TrialBrowser,
		Immutable: slices.Clone(t.Immutable), Verification: t.Verification,
	}
	if err := pins.validate(); err != nil {
		return V2TrialGuestPins{}, nil, err
	}
	if digestOfBytes(instructions) != t.Instructions.Digest {
		return V2TrialGuestPins{}, nil, errors.New("trial instructions digest differs from the profile pin")
	}
	return pins, instructions, nil
}

// v2TrialPins returns the contract and exact trial.md bytes for the desk's
// validated profile. Production desks validate the whole profile at startup;
// a desk without a profile file (library test fixture) validates the trial
// contract and instructions directly.
func (d *V2Desk) v2TrialPins() (V2TrialGuestPins, []byte, error) {
	if d == nil || d.profile == nil {
		return V2TrialGuestPins{}, nil, errors.New("V2 trial requires the validated credential-free profile")
	}
	if d.cfg.Orders.V2ProfileFile != "" {
		profile, err := d.V2Profile()
		if err != nil {
			return V2TrialGuestPins{}, nil, err
		}
		return v2TrialPinsFromProfile(profile)
	}
	return v2TrialPinsFromProfile(*d.profile)
}

// V2TrialGuestManifest is the only launch material written into the guest.
// It carries no reviewer grant, gateway credential, journal key or model
// secret; the guest receives only its one-time relay ticket.
type V2TrialGuestManifest struct {
	Schema             string        `json:"schema"`
	Session            string        `json:"session"`
	Guest              string        `json:"guest"`
	Relay              string        `json:"relay"`
	RelayTLS           bool          `json:"relay_tls"`
	Ticket             string        `json:"ticket"`
	Fixture            string        `json:"fixture"`
	Origin             string        `json:"origin"`
	PackageDigest      string        `json:"package_digest"`
	InstructionsDigest string        `json:"instructions_digest"`
	EvidenceDigest     string        `json:"evidence_digest"`
	AllowedInputs      []string      `json:"allowed_inputs"`
	Limits             V2TrialLimits `json:"limits"`
	ClientPath         string        `json:"client_path"`
	BrowserPath        string        `json:"browser_path"`
	PackagePath        string        `json:"package_path"`
	InstructionsPath   string        `json:"instructions_path"`
	IssuedAt           time.Time     `json:"issued_at"`
	ExpiresAt          time.Time     `json:"expires_at"`
	AbsoluteDeadline   time.Time     `json:"absolute_deadline"`
	IdleSeconds        int           `json:"idle_seconds"`
}

func (m V2TrialGuestManifest) validate() error {
	if m.Schema != V2TrialGuestManifestSchema || !orderName.MatchString(m.Session) || v2TrialRef(m.Guest) != nil {
		return errors.New("invalid trial guest manifest identity")
	}
	relay, err := v2TrialRelayAddress(m.Relay)
	if err != nil || relay != m.Relay {
		return errors.New("invalid trial guest manifest relay")
	}
	host, _, splitErr := net.SplitHostPort(relay)
	if splitErr != nil {
		return errors.New("invalid trial guest manifest relay")
	}
	if !v2TrialLoopback(host) && !m.RelayTLS {
		return errors.New("non-loopback trial guest relay requires TLS")
	}
	if m.Ticket == "" || len(m.Ticket) > 512 || strings.TrimSpace(m.Ticket) != m.Ticket {
		return errors.New("invalid trial guest one-time ticket")
	}
	if v2TrialRef(m.Fixture) != nil {
		return errors.New("invalid trial guest fixture")
	}
	if origin, err := v2TrialOrigin(m.Origin); err != nil || origin != m.Origin {
		return errors.New("invalid trial guest origin")
	}
	for _, digest := range []string{m.PackageDigest, m.InstructionsDigest, m.EvidenceDigest} {
		if !evidenceDigestShapePattern.MatchString(digest) {
			return errors.New("invalid trial guest evidence digest")
		}
	}
	if len(m.AllowedInputs) == 0 || len(m.AllowedInputs) > v2TrialMaxInputs {
		return errors.New("trial guest manifest needs bounded approved inputs")
	}
	for _, input := range m.AllowedInputs {
		if !evidenceDigestShapePattern.MatchString(input) {
			return errors.New("invalid trial guest approved input")
		}
	}
	if m.Limits == (V2TrialLimits{}) {
		return errors.New("trial guest manifest needs explicit limits")
	}
	if err := m.Limits.validate(); err != nil {
		return err
	}
	for name, path := range map[string]string{
		"client": m.ClientPath, "browser": m.BrowserPath,
		"package": m.PackagePath, "instructions": m.InstructionsPath,
	} {
		if !strings.HasPrefix(path, "/") || len(path) > 512 || strings.ContainsAny(path, "\x00\r\n") {
			return fmt.Errorf("invalid trial guest %s path", name)
		}
	}
	if m.PackagePath != v2TrialPackagePath || m.InstructionsPath != v2TrialInstructionsPath {
		return errors.New("trial guest manifest package paths differ from the installed candidate")
	}
	if m.IssuedAt.IsZero() || m.ExpiresAt.IsZero() || m.AbsoluteDeadline.IsZero() ||
		!m.ExpiresAt.After(m.IssuedAt) || m.AbsoluteDeadline.Before(m.ExpiresAt) ||
		m.ExpiresAt.Sub(m.IssuedAt) > v2TrialMaxLifetime || m.AbsoluteDeadline.Sub(m.IssuedAt) > v2TrialMaxAbsolute {
		return errors.New("invalid trial guest manifest lifetime")
	}
	if m.IdleSeconds < 1 || m.IdleSeconds > 3600 || time.Duration(m.IdleSeconds)*time.Second > m.AbsoluteDeadline.Sub(m.IssuedAt) {
		return errors.New("invalid trial guest manifest idle limit")
	}
	return nil
}

func v2TrialManifestDigest(m V2TrialGuestManifest) (string, error) {
	if err := m.validate(); err != nil {
		return "", err
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return "", err
	}
	return digestOfBytes(raw), nil
}

// writeV2TrialGuestManifest writes the bounded launch manifest into the guest
// and verifies the exact bytes are readable back.
func writeV2TrialGuestManifest(ctx context.Context, sb sandbox.Sandbox, manifest V2TrialGuestManifest) (string, error) {
	if sb == nil || ctx == nil || ctx.Err() != nil {
		return "", errors.New("trial guest manifest requires a live guest")
	}
	raw, err := json.Marshal(manifest)
	if err != nil {
		return "", err
	}
	if len(raw) == 0 || len(raw) > v2TrialGuestManifestMax {
		return "", errors.New("trial guest manifest exceeds its bound")
	}
	if err = writeTrialGuestFile(ctx, sb, V2TrialGuestManifestPath, raw); err != nil {
		return "", err
	}
	got, err := sb.ReadFile(ctx, V2TrialGuestManifestPath)
	if err != nil || !bytes.Equal(got, raw) {
		return "", errors.New("trial guest did not retain the exact launch manifest")
	}
	return digestOfBytes(raw), nil
}

func writeTrialGuestFile(ctx context.Context, sb sandbox.Sandbox, path string, data []byte) error {
	if err := sb.WriteFile(ctx, path, data); err != nil {
		return fmt.Errorf("write trial guest %s: %w", path, err)
	}
	if len(data) == 0 || len(data) > 16<<20 || path != V2TrialGuestManifestPath && path != v2TrialPackagePath && path != v2TrialInstructionsPath {
		return errors.New("invalid trial guest file write")
	}
	return nil
}

// VerifyV2TrialGuestPins proves the disposable guest template carries the
// pinned immutable guest-side browser/client programs and candidate runtime.
// A missing or mismatched /opt program refuses the session before launch.
func VerifyV2TrialGuestPins(ctx context.Context, sb sandbox.Sandbox, pins V2TrialGuestPins) error {
	if sb == nil || ctx == nil || ctx.Err() != nil {
		return errors.New("trial guest pin verification requires a live guest")
	}
	if err := pins.validate(); err != nil {
		return err
	}
	if sb.Template() != pins.Template {
		return fmt.Errorf("trial guest template %q differs from the pin %q", sb.Template(), pins.Template)
	}
	checked := map[string]bool{}
	for _, pin := range append(slices.Clone(pins.Immutable), pins.Client, pins.Browser) {
		if checked[pin.Path] {
			continue
		}
		checked[pin.Path] = true
		data, err := sb.ReadFile(ctx, pin.Path)
		if err != nil {
			return fmt.Errorf("pinned trial guest program %q is missing: %w", pin.Path, err)
		}
		if digestOfBytes(data) != pin.Digest {
			return fmt.Errorf("pinned trial guest program %q digest mismatch", pin.Path)
		}
	}
	return nil
}

// installV2TrialCandidate writes the exact candidate package and trial.md into
// the disposable guest and proves the guest received them unchanged.
func installV2TrialCandidate(ctx context.Context, sb sandbox.Sandbox, packageBytes, instructions []byte, packageDigest, instructionsDigest string) error {
	if sb == nil || len(packageBytes) == 0 || len(instructions) == 0 ||
		digestOfBytes(packageBytes) != packageDigest || digestOfBytes(instructions) != instructionsDigest {
		return errors.New("trial candidate bytes do not match their sealed digests")
	}
	if err := writeTrialGuestFile(ctx, sb, v2TrialPackagePath, packageBytes); err != nil {
		return fmt.Errorf("write candidate package: %w", err)
	}
	if err := writeTrialGuestFile(ctx, sb, v2TrialInstructionsPath, instructions); err != nil {
		return fmt.Errorf("write trial instructions: %w", err)
	}
	for path, want := range map[string]string{
		v2TrialPackagePath:      packageDigest,
		v2TrialInstructionsPath: instructionsDigest,
	} {
		got, err := sb.ReadFile(ctx, path)
		if err != nil || digestOfBytes(got) != want {
			return fmt.Errorf("trial guest did not receive the exact %s bytes", path)
		}
	}
	return nil
}

// V2TrialGuestClient is the guest-side runtime contract used by the pinned
// browser/client executable and by test fixtures. It opens only the outbound
// ticket-authenticated relay channel and exchanges framed display/export and
// input data. It holds no gateway, reviewer or journal credential.
type V2TrialGuestClient struct {
	Transport   *V2TrialTransport
	DisplayText string
	ExportCSV   []byte
	// OnInput optionally observes bounded input events (never persisted).
	OnInput func(V2TrialInput)
	// OnReady is called after the relay accepts the guest handshake.
	OnReady func()
	// MaxFrames bounds one session's emitted frames.
	MaxFrames int
}

// Run opens the outbound guest channel, sends bounded display/export frames
// and serves input until the session closes or the context ends.
func (c *V2TrialGuestClient) Run(ctx context.Context, manifest V2TrialGuestManifest) error {
	if c == nil || c.Transport == nil || ctx == nil {
		return errors.New("trial guest client is not configured")
	}
	if err := manifest.validate(); err != nil {
		return err
	}
	host, _, err := net.SplitHostPort(manifest.Relay)
	if err != nil {
		return err
	}
	if !v2TrialLoopback(host) && !manifest.RelayTLS {
		return errors.New("guest refuses a plaintext non-loopback relay")
	}
	if c.Transport.RelayAddress != manifest.Relay {
		return errors.New("trial transport relay differs from the guest manifest")
	}
	guest, err := c.Transport.OpenGuest(ctx, V2TrialGuestHello{
		Session: manifest.Session, Guest: manifest.Guest, Fixture: manifest.Fixture, Ticket: manifest.Ticket,
	})
	if err != nil {
		return err
	}
	defer guest.Close()
	if c.OnReady != nil {
		c.OnReady()
	}
	display := c.DisplayText
	if display == "" {
		display = "candidate " + manifest.PackageDigest + " fixture " + manifest.Fixture
	}
	if err := guest.SendDisplay(display); err != nil {
		return err
	}
	if len(c.ExportCSV) != 0 {
		if err := guest.SendExport(c.ExportCSV); err != nil {
			return err
		}
	}
	frames := 0
	for {
		if c.MaxFrames > 0 && frames >= c.MaxFrames {
			return nil
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		input, err := guest.ReadInput()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		frames++
		if c.OnInput != nil {
			c.OnInput(input)
		}
		if err := guest.SendDisplay("input " + input.Type); err != nil {
			return err
		}
	}
}

// trialGuestProgramDigest is a helper for fixture templates to pin the
// executable bytes and verify them locally.
func trialGuestProgramDigest(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}
