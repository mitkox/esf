package factory

// KTD9 trial transport. A reviewer never connects to a guest address. The
// disposable browser inside Cube starts one outbound, authenticated channel to
// an allowlisted relay. The relay receives the coordinator-signed, short-lived
// session grant over a separate private connection and passes only bounded
// display and input frames between the authenticated viewer and that guest.
//
// The relay holds no candidate evidence. Successful access and the separately
// confirmed Cube teardown are recorded as trial receipts, while trial input
// never becomes machine proof. The production launch entry point stays closed
// until the coordinator, package and provider wiring is installed.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"encoding/binary"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/mitkox/esf/internal/sandbox"
)

const (
	// V2TrialSchema names the trial receipt and grant envelope.
	V2TrialSchema = "esf/order/trial/v2"

	v2TrialGrantDomain    = "esf/order/trial/grant/v2\x00"
	v2TrialFrameVersion   = "esf/order/trial/frame/v2"
	v2TrialControlVersion = "esf/order/trial/control/v2"

	// V2TrialRole is the only role a trial grant may carry. A trial observer
	// cannot write verifier evidence.
	V2TrialRole = "trial"

	// Display frames only travel guest to viewer. Input frames only travel
	// viewer to guest. Anything else, including clipboard, file, download and
	// control frames, is refused on the display path.
	V2TrialFrameDisplay = "display.text"
	V2TrialFrameExport  = "display.export"
	V2TrialFrameKey     = "input.key"
	V2TrialFramePointer = "input.pointer"
	V2TrialFrameClose   = "close"

	v2TrialGuestHello  = "guest.hello"
	v2TrialGuestReady  = "guest.ready"
	v2TrialViewerHello = "viewer.hello"
	v2TrialViewerReady = "viewer.ready"
	v2TrialRefused     = "refused"

	v2TrialControlAuthorize = "control.authorize"
	v2TrialControlRenew     = "control.renew"
	v2TrialControlRevoke    = "control.revoke"
	v2TrialControlClose     = "control.close"
	v2TrialControlPing      = "control.ping"
	v2TrialControlAck       = "control.ack"
	v2TrialControlDomain    = "esf/order/trial/control/v2\x00"

	// Bounds are deliberately small: a display frame is a sanitized text or
	// image payload, an input is a keystroke or pointer event, and a CSV export
	// is a rendered plain text reader, never a spreadsheet document.
	v2TrialDefaultFrameBytes  = 64 << 10
	v2TrialDefaultExportBytes = 64 << 10
	v2TrialDefaultInputBytes  = 64
	v2TrialDefaultFramesPerS  = 240
	v2TrialDefaultBytesPerS   = 2 << 20
	v2TrialDefaultWidth       = 1920
	v2TrialDefaultHeight      = 1080
	v2TrialDefaultSessions    = 16

	v2TrialMaxSessions    = 64
	v2TrialMaxExportRows  = 10_000
	v2TrialMaxExportCells = 256
	v2TrialMaxLifetime    = 30 * time.Minute
	v2TrialMaxAbsolute    = 2 * time.Hour
	v2TrialClockSkew      = 30 * time.Second
	v2TrialHandshake      = 5 * time.Second
	v2TrialWriteTimeout   = 10 * time.Second
)

var (
	// errV2TrialNotWired keeps the production launch path visibly closed until
	// the coordinator, package and Cube wiring is supplied.
	errV2TrialNotWired      = errors.New("V2 trial launch is not wired in this build")
	errV2TrialRefused       = errors.New("V2 trial request refused")
	errV2TrialFrameTooLarge = errors.New("V2 trial frame exceeds its size limit")
)

// V2TrialLimits bounds one relay, one session and one frame.
type V2TrialLimits struct {
	MaxFrameBytes      int `json:"max_frame_bytes"`
	MaxExportBytes     int `json:"max_export_bytes"`
	MaxInputBytes      int `json:"max_input_bytes"`
	MaxFramesPerSecond int `json:"max_frames_per_second"`
	MaxBytesPerSecond  int `json:"max_bytes_per_second"`
	MaxWidth           int `json:"max_width"`
	MaxHeight          int `json:"max_height"`
	MaxSessions        int `json:"max_sessions"`
}

func defaultV2TrialLimits() V2TrialLimits {
	return V2TrialLimits{
		MaxFrameBytes:      v2TrialDefaultFrameBytes,
		MaxExportBytes:     v2TrialDefaultExportBytes,
		MaxInputBytes:      v2TrialDefaultInputBytes,
		MaxFramesPerSecond: v2TrialDefaultFramesPerS,
		MaxBytesPerSecond:  v2TrialDefaultBytesPerS,
		MaxWidth:           v2TrialDefaultWidth,
		MaxHeight:          v2TrialDefaultHeight,
		MaxSessions:        v2TrialDefaultSessions,
	}
}

func (l V2TrialLimits) validate() error {
	switch {
	case l.MaxFrameBytes < 512 || l.MaxFrameBytes > 1<<20:
		return errors.New("invalid trial frame limit")
	case l.MaxExportBytes < 1 || l.MaxExportBytes > l.MaxFrameBytes:
		return errors.New("invalid trial export limit")
	case l.MaxInputBytes < 1 || l.MaxInputBytes > l.MaxFrameBytes:
		return errors.New("invalid trial input limit")
	case l.MaxFramesPerSecond < 1 || l.MaxFramesPerSecond > 10_000:
		return errors.New("invalid trial frame rate")
	case l.MaxBytesPerSecond < 1 || l.MaxBytesPerSecond > 64<<20:
		return errors.New("invalid trial byte rate")
	case l.MaxWidth < 1 || l.MaxWidth > 16_384 || l.MaxHeight < 1 || l.MaxHeight > 16_384:
		return errors.New("invalid trial display bounds")
	case l.MaxSessions < 1 || l.MaxSessions > v2TrialMaxSessions:
		return errors.New("invalid trial session limit")
	}
	return nil
}

// V2TrialGrant is the coordinator-signed authorization for one short-lived
// trial session. It is passed to the relay over the private coordinator
// connection and never to the candidate browser. The guest receives only its
// own one-time channel ticket, which is bound here by digest.
type V2TrialGrant struct {
	Version            string    `json:"version"`
	Project            string    `json:"project"`
	Order              string    `json:"order"`
	Session            string    `json:"session"`
	Assignment         string    `json:"assignment,omitempty"`
	Generation         uint64    `json:"generation,omitempty"`
	Principal          string    `json:"principal"`
	Role               string    `json:"role"`
	PackageDigest      string    `json:"package_digest"`
	InstructionsDigest string    `json:"instructions_digest"`
	EvidenceDigest     string    `json:"evidence_digest"`
	Guests             []string  `json:"guests"`
	Fixtures           []string  `json:"fixtures"`
	Relay              string    `json:"relay"`
	Origin             string    `json:"origin"`
	IssuedAt           time.Time `json:"issued_at"`
	ExpiresAt          time.Time `json:"expires_at"`
	AbsoluteDeadline   time.Time `json:"absolute_deadline"`
	IdleSeconds        int       `json:"idle_seconds"`
	TicketDigest       string    `json:"ticket_digest"`
	Signature          []byte    `json:"signature,omitempty"`
}

func (g V2TrialGrant) payload() ([]byte, error) {
	g.Signature = nil
	return json.Marshal(g)
}

// SignV2TrialGrant signs the canonical grant bytes. It is a coordinator
// operation: the private key must stay outside the execution worker and guest.
func SignV2TrialGrant(grant *V2TrialGrant, key ed25519.PrivateKey) error {
	if grant == nil || len(key) != ed25519.PrivateKeySize {
		return errors.New("V2 trial grant requires a signing key")
	}
	if err := grant.validate(); err != nil {
		return err
	}
	raw, err := grant.payload()
	if err != nil {
		return err
	}
	grant.Signature = ed25519.Sign(key, append([]byte(v2TrialGrantDomain), raw...))
	return nil
}

// VerifyV2TrialGrant verifies the binding, signature and current validity.
func VerifyV2TrialGrant(grant V2TrialGrant, key ed25519.PublicKey, now time.Time) error {
	if err := grant.validate(); err != nil {
		return err
	}
	if len(key) != ed25519.PublicKeySize || len(grant.Signature) != ed25519.SignatureSize {
		return errors.New("unauthenticated V2 trial grant")
	}
	raw, err := grant.payload()
	if err != nil {
		return err
	}
	if !ed25519.Verify(key, append([]byte(v2TrialGrantDomain), raw...), grant.Signature) {
		return errors.New("unauthenticated V2 trial grant")
	}
	if now.Add(v2TrialClockSkew).Before(grant.IssuedAt) {
		return errors.New("V2 trial grant is not yet valid")
	}
	if !now.Before(grant.ExpiresAt) || now.After(grant.AbsoluteDeadline) {
		return errors.New("V2 trial grant has expired")
	}
	return nil
}

func (g V2TrialGrant) validate() error {
	if g.Version != V2TrialSchema || !orderName.MatchString(g.Project) || !orderName.MatchString(g.Order) ||
		!orderName.MatchString(g.Session) || strings.TrimSpace(g.Principal) == "" || len(g.Principal) > 200 ||
		g.Role != V2TrialRole {
		return errors.New("invalid V2 trial grant identity")
	}
	if g.Assignment != "" && !orderName.MatchString(g.Assignment) {
		return errors.New("invalid V2 trial grant assignment")
	}
	for _, digest := range []string{g.PackageDigest, g.InstructionsDigest, g.EvidenceDigest, g.TicketDigest} {
		if !evidenceDigestShapePattern.MatchString(digest) {
			return errors.New("invalid V2 trial grant digest")
		}
	}
	if len(g.Guests) == 0 || len(g.Guests) > 16 || len(g.Fixtures) == 0 || len(g.Fixtures) > 32 {
		return errors.New("incomplete V2 trial grant scope")
	}
	seen := map[string]bool{}
	for _, guest := range g.Guests {
		if err := v2TrialRef(guest); err != nil || seen[guest] {
			return errors.New("invalid V2 trial guest binding")
		}
		seen[guest] = true
	}
	seen = map[string]bool{}
	for _, fixture := range g.Fixtures {
		if err := v2TrialRef(fixture); err != nil || seen[fixture] {
			return errors.New("invalid V2 trial fixture binding")
		}
		seen[fixture] = true
	}
	relay, err := v2TrialRelayAddress(g.Relay)
	if err != nil || relay != g.Relay {
		return errors.New("invalid V2 trial relay address")
	}
	origin, err := v2TrialOrigin(g.Origin)
	if err != nil || origin != g.Origin {
		return errors.New("invalid V2 trial viewer origin")
	}
	if g.IssuedAt.IsZero() || g.ExpiresAt.IsZero() || g.AbsoluteDeadline.IsZero() ||
		!g.ExpiresAt.After(g.IssuedAt) || g.ExpiresAt.Sub(g.IssuedAt) > v2TrialMaxLifetime ||
		g.AbsoluteDeadline.Before(g.ExpiresAt) || g.AbsoluteDeadline.Sub(g.IssuedAt) > v2TrialMaxAbsolute {
		return errors.New("invalid V2 trial grant lifetime")
	}
	if g.IdleSeconds < 1 || g.IdleSeconds > 3600 {
		return errors.New("invalid V2 trial idle deadline")
	}
	return nil
}

// v2TrialRef validates a bounded opaque reference such as a Cube guest ID or a
// permitted fixture label.
func v2TrialRef(value string) error {
	if value == "" || len(value) > 256 || strings.TrimSpace(value) != value ||
		strings.ContainsAny(value, "\x00\r\n\t") {
		return errors.New("invalid trial reference")
	}
	return nil
}

func v2TrialRelayAddress(raw string) (string, error) {
	if raw == "" || strings.TrimSpace(raw) != raw || strings.Contains(raw, "://") {
		return "", errors.New("invalid trial relay address")
	}
	host, port, err := net.SplitHostPort(raw)
	if err != nil || host == "" || port == "" || strings.ContainsAny(host, "*/@\\?#[]") {
		return "", errors.New("invalid trial relay address")
	}
	number, err := strconv.Atoi(port)
	if err != nil || number < 1 || number > 65535 {
		return "", errors.New("invalid trial relay port")
	}
	return net.JoinHostPort(host, strconv.Itoa(number)), nil
}

func v2TrialOrigin(raw string) (string, error) {
	if raw == "" || strings.TrimSpace(raw) != raw {
		return "", errors.New("invalid trial origin")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
		(u.Path != "" && u.Path != "/") {
		return "", errors.New("invalid trial origin")
	}
	return strings.TrimSuffix(raw, "/"), nil
}

func v2TrialContains(list []string, value string) bool { return slices.Contains(list, value) }

func v2TrialTicketDigest(ticket string) string { return digestOfBytes([]byte(ticket)) }

// NewV2TrialTicket returns a one-time guest channel ticket and the digest that
// the coordinator binds into the signed grant. The browser receives only the
// ticket; it never receives the grant or a gateway credential.
func NewV2TrialTicket() (string, string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", "", err
	}
	ticket := hex.EncodeToString(raw[:])
	return ticket, v2TrialTicketDigest(ticket), nil
}

// RenderV2TrialCSV validates the guest's exported CSV and returns it as bounded
// plain text. The original bytes are preserved exactly, including quotes,
// field order and line endings, so the viewer reads the csv file rather than a
// spreadsheet evaluation. The syntax check bounds rows and cells before any
// text reaches the relay.
func RenderV2TrialCSV(raw []byte, maxBytes int) (string, error) {
	if maxBytes <= 0 || len(raw) == 0 || len(raw) > maxBytes {
		return "", errors.New("CSV export exceeds its bound")
	}
	if !utf8.Valid(raw) {
		return "", errors.New("CSV export is not valid UTF-8")
	}
	if !v2TrialPlainText(string(raw), maxBytes) {
		return "", errors.New("CSV export contains unsupported control characters")
	}
	reader := csv.NewReader(bytes.NewReader(raw))
	reader.FieldsPerRecord = -1
	rows := 0
	for {
		record, err := reader.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return "", errors.New("CSV export is not valid delimited text")
		}
		rows++
		if rows > v2TrialMaxExportRows || len(record) > v2TrialMaxExportCells {
			return "", errors.New("CSV export exceeds its row or column bound")
		}
	}
	if rows == 0 {
		return "", errors.New("CSV export is empty")
	}
	return string(raw), nil
}

// v2TrialPlainText accepts printable UTF-8 plus tab and line endings only.
func v2TrialPlainText(text string, maxBytes int) bool {
	if maxBytes <= 0 || len(text) > maxBytes || !utf8.ValidString(text) {
		return false
	}
	for _, r := range text {
		if r == '\t' || r == '\n' || r == '\r' {
			continue
		}
		if r == 0 || r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// v2TrialFrame is the only display/input wire type. The decoder rejects unknown
// fields and trailing data so a peer cannot smuggle a second decision into one
// frame.
type v2TrialFrame struct {
	Version            string                  `json:"version"`
	Type               string                  `json:"type"`
	Session            string                  `json:"session,omitempty"`
	Guest              string                  `json:"guest,omitempty"`
	Ticket             string                  `json:"ticket,omitempty"`
	Origin             string                  `json:"origin,omitempty"`
	Fixture            string                  `json:"fixture,omitempty"`
	Principal          string                  `json:"principal,omitempty"`
	Assignment         string                  `json:"assignment,omitempty"`
	PackageDigest      string                  `json:"package_digest,omitempty"`
	InstructionsDigest string                  `json:"instructions_digest,omitempty"`
	EvidenceDigest     string                  `json:"evidence_digest,omitempty"`
	ViewerAssertion    *V2TrialViewerAssertion `json:"viewer_assertion,omitempty"`
	Text               string                  `json:"text,omitempty"`
	X                  int                     `json:"x,omitempty"`
	Y                  int                     `json:"y,omitempty"`
	Reason             string                  `json:"reason,omitempty"`
}

// V2TrialGuestHello opens the outbound browser channel.
type V2TrialGuestHello struct {
	Session string `json:"session"`
	Guest   string `json:"guest"`
	Fixture string `json:"fixture"`
	Ticket  string `json:"-"`
}

func (h V2TrialGuestHello) validate() error {
	if !orderName.MatchString(h.Session) || v2TrialRef(h.Guest) != nil || v2TrialRef(h.Fixture) != nil ||
		h.Ticket == "" || len(h.Ticket) > 512 || strings.TrimSpace(h.Ticket) != h.Ticket {
		return errors.New("invalid V2 trial guest channel")
	}
	return nil
}

// V2TrialViewerHello binds the reviewer's viewer to the launch-time entitlement.
type V2TrialViewerHello struct {
	Session            string                 `json:"session"`
	Origin             string                 `json:"origin"`
	Fixture            string                 `json:"fixture"`
	Principal          string                 `json:"principal,omitempty"`
	Assignment         string                 `json:"assignment,omitempty"`
	PackageDigest      string                 `json:"package_digest"`
	InstructionsDigest string                 `json:"instructions_digest"`
	EvidenceDigest     string                 `json:"evidence_digest"`
	ViewerAssertion    V2TrialViewerAssertion `json:"viewer_assertion"`
}

func (h V2TrialViewerHello) validate() error {
	if !orderName.MatchString(h.Session) || v2TrialRef(h.Fixture) != nil {
		return errors.New("invalid V2 trial viewer channel")
	}
	if h.Principal != "" && (strings.TrimSpace(h.Principal) == "" || h.Principal != strings.TrimSpace(h.Principal) || len(h.Principal) > 200) {
		return errors.New("invalid V2 trial viewer principal")
	}
	if h.Assignment != "" && !orderName.MatchString(h.Assignment) {
		return errors.New("invalid V2 trial viewer assignment")
	}
	if _, err := v2TrialOrigin(h.Origin); err != nil {
		return err
	}
	for _, digest := range []string{h.PackageDigest, h.InstructionsDigest, h.EvidenceDigest} {
		if !evidenceDigestShapePattern.MatchString(digest) {
			return errors.New("invalid V2 trial viewer evidence binding")
		}
	}
	if err := h.ViewerAssertion.validate(); err != nil {
		return errors.New("invalid V2 trial viewer assertion")
	}
	return nil
}

// V2TrialInput is a bounded keyboard or pointer event. It is never stored in
// the access receipt.
type V2TrialInput struct {
	Type string
	Text string
	X, Y int
}

// V2TrialDisplay is one display or export frame received by the viewer.
type V2TrialDisplay struct {
	Type    string
	Fixture string
	Text    string
}

// V2TrialAccessRecord records that a reviewer actually used the relay. It
// holds counts, never input content, and stays separate from candidate proof.
type V2TrialAccessRecord struct {
	Session            string    `json:"session"`
	Principal          string    `json:"principal"`
	Guest              string    `json:"guest"`
	Relay              string    `json:"relay"`
	ViewerOrigin       string    `json:"viewer_origin"`
	Fixture            string    `json:"fixture"`
	PackageDigest      string    `json:"package_digest"`
	InstructionsDigest string    `json:"instructions_digest"`
	EvidenceDigest     string    `json:"evidence_digest"`
	OpenedAt           time.Time `json:"opened_at,omitempty"`
	ClosedAt           time.Time `json:"closed_at,omitempty"`
	DisplayFrames      int       `json:"display_frames"`
	InputFrames        int       `json:"input_frames"`
	CloseReason        string    `json:"close_reason,omitempty"`
}

// V2TrialTeardownRecord records the separate Cube cleanup result. Confirmed
// teardown requires both a successful destroy and an empty inventory lookup;
// an uncertain destroy remains visible and blocks readiness.
type V2TrialTeardownRecord struct {
	Session     string    `json:"session"`
	Guests      []string  `json:"guests"`
	AttemptedAt time.Time `json:"attempted_at"`
	Destroyed   bool      `json:"destroyed"`
	Confirmed   bool      `json:"confirmed"`
	Remaining   []string  `json:"remaining,omitempty"`
	Uncertainty string    `json:"uncertainty,omitempty"`
}

// V2TrialReceipt joins access and cleanup without turning either into
// candidate evidence.
type V2TrialReceipt struct {
	Schema   string                `json:"schema"`
	Session  string                `json:"session"`
	Access   V2TrialAccessRecord   `json:"access"`
	Teardown V2TrialTeardownRecord `json:"teardown"`
}

// Ready reports whether a trial receipt may support acceptance.
func (r V2TrialReceipt) Ready() error {
	if r.Schema != V2TrialSchema || r.Session == "" || r.Access.Session != r.Session ||
		r.Access.OpenedAt.IsZero() || r.Access.ClosedAt.IsZero() || r.Access.CloseReason == "" {
		return errors.New("trial receipt has no complete access record")
	}
	if r.Teardown.Session != r.Session || len(r.Teardown.Guests) == 0 || !r.Teardown.Confirmed {
		return errors.New("trial teardown is unconfirmed; acceptance is blocked")
	}
	return nil
}

// JoinV2TrialReceipt keeps the relay access record and the Cube teardown
// record adjacent but separate.
func JoinV2TrialReceipt(access V2TrialAccessRecord, teardown V2TrialTeardownRecord) V2TrialReceipt {
	return V2TrialReceipt{Schema: V2TrialSchema, Session: access.Session, Access: access, Teardown: teardown}
}

// V2TrialControlFrame is accepted only on the private coordinator connection.
// Open, renewal, revoke and close frames carry the coordinator's Ed25519
// signature when the relay requires signed control (production).
type V2TrialControlFrame struct {
	Version   string        `json:"version"`
	Type      string        `json:"type"`
	Grant     *V2TrialGrant `json:"grant,omitempty"`
	Session   string        `json:"session,omitempty"`
	Reason    string        `json:"reason,omitempty"`
	Signature []byte        `json:"signature,omitempty"`
}

func (f V2TrialControlFrame) payload() ([]byte, error) {
	f.Signature = nil
	return json.Marshal(f)
}

// Sign signs one control frame with the coordinator key.
func (f *V2TrialControlFrame) Sign(key ed25519.PrivateKey) error {
	if f == nil || len(key) != ed25519.PrivateKeySize {
		return errors.New("trial control requires a coordinator signing key")
	}
	raw, err := f.payload()
	if err != nil {
		return err
	}
	f.Signature = ed25519.Sign(key, append([]byte(v2TrialControlDomain), raw...))
	return nil
}

// VerifyV2TrialControlFrame authenticates a signed control frame against the
// pinned coordinator public key and rejects unsigned or wrong-key frames.
func VerifyV2TrialControlFrame(f V2TrialControlFrame, key ed25519.PublicKey) error {
	if len(key) != ed25519.PublicKeySize || len(f.Signature) != ed25519.SignatureSize {
		return errors.New("unauthenticated trial control frame")
	}
	raw, err := f.payload()
	if err != nil {
		return err
	}
	if !ed25519.Verify(key, append([]byte(v2TrialControlDomain), raw...), f.Signature) {
		return errors.New("unauthenticated trial control frame")
	}
	return nil
}

type v2TrialControlFrame = V2TrialControlFrame

// V2TrialRelayConfig configures the trusted relay.
type V2TrialRelayConfig struct {
	PublicKey      ed25519.PublicKey
	AllowedRelays  []string
	AllowedOrigins []string
	Limits         V2TrialLimits
	// Check performs fresh permission, lease and entitlement checks. It runs
	// at authorization, attachment, every forwarded frame and every renewal.
	Check func(context.Context, V2TrialGrant) error
	// CheckStage names the stage of a check (authorize, attach, renew,
	// frame) for production coordinator Check RPCs. Check still runs.
	CheckStage func(context.Context, V2TrialGrant, string) error
	// AttachGuest records the actual disposable guest identity on the durable
	// trial lease before guest checks run. The production coordinator binds
	// the ticket-authenticated guest by its real Cube ID.
	AttachGuest func(context.Context, V2TrialGrant, string) error
	// CheckGuest validates the attached guest identity when non-nil. The
	// production coordinator confirms the guest against its durable lease;
	// library callers without it fall back to grant.Guests.
	CheckGuest func(context.Context, V2TrialGrant, string) error
	// RequireSignedControl makes the private control connection require the
	// coordinator's signature on every open/renew/revoke/close frame.
	RequireSignedControl bool
	Now                  func() time.Time
}

// V2TrialRelay passes display and input between one authenticated viewer and
// one authenticated guest. It never accepts control or decision frames on the
// display path.
type V2TrialRelay struct {
	cfg      V2TrialRelayConfig
	limits   V2TrialLimits
	mu       sync.Mutex
	sessions map[string]*v2TrialRelaySession
	closed   bool
}

type v2TrialRelaySession struct {
	mu sync.Mutex

	grant  V2TrialGrant
	guest  net.Conn
	viewer net.Conn

	guestSeen  bool
	viewerSeen bool
	pairReady  chan struct{}
	pairOnce   sync.Once
	done       chan struct{}
	closeOnce  sync.Once
	closed     bool
	reason     string
	access     V2TrialAccessRecord

	lastFrame   time.Time
	windowStart time.Time
	windowFrame int
	windowBytes int
}

// NewV2TrialRelay validates the trusted relay configuration.
func NewV2TrialRelay(cfg V2TrialRelayConfig) (*V2TrialRelay, error) {
	if len(cfg.PublicKey) != ed25519.PublicKeySize {
		return nil, errors.New("trial relay requires a coordinator public key")
	}
	if cfg.Limits == (V2TrialLimits{}) {
		cfg.Limits = defaultV2TrialLimits()
	}
	if err := cfg.Limits.validate(); err != nil {
		return nil, err
	}
	if len(cfg.AllowedRelays) == 0 || len(cfg.AllowedOrigins) == 0 {
		return nil, errors.New("trial relay requires allowlisted relays and origins")
	}
	for _, relay := range cfg.AllowedRelays {
		if _, err := v2TrialRelayAddress(relay); err != nil {
			return nil, err
		}
	}
	for _, origin := range cfg.AllowedOrigins {
		if _, err := v2TrialOrigin(origin); err != nil {
			return nil, err
		}
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &V2TrialRelay{cfg: cfg, limits: cfg.Limits, sessions: map[string]*v2TrialRelaySession{}}, nil
}

func (r *V2TrialRelay) now() time.Time { return r.cfg.Now().UTC() }

func (r *V2TrialRelay) checkStage(ctx context.Context, grant V2TrialGrant, stage string) error {
	if r == nil || r.cfg.CheckStage == nil {
		return nil
	}
	return r.cfg.CheckStage(ctx, grant, stage)
}

func (r *V2TrialRelay) limitsOr() V2TrialLimits { return r.limits }

// ServeControl serves the private coordinator connection. The first frame
// carries the signed grant; later frames renew or revoke. Loss of this
// connection closes every session because the relay can no longer prove that
// the session remains authorized.
func (r *V2TrialRelay) ServeControl(ctx context.Context, conn net.Conn) error {
	if conn == nil {
		return errors.New("trial control requires a connection")
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	defer func() {
		_ = conn.Close()
		r.closeAll("trial control channel lost")
	}()
	for {
		frame, err := readV2TrialControl(conn, r.limits.MaxFrameBytes)
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
				return errors.New("trial control channel lost")
			}
			return fmt.Errorf("trial control channel: %w", err)
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		reply := v2TrialControlFrame{Version: v2TrialControlVersion, Type: v2TrialControlAck}
		if r.cfg.RequireSignedControl {
			if err := VerifyV2TrialControlFrame(frame, r.cfg.PublicKey); err != nil {
				reply.Type = v2TrialRefused
				reply.Reason = err.Error()
				if err := writeV2TrialControl(conn, reply, r.limits.MaxFrameBytes); err != nil {
					return err
				}
				continue
			}
		}
		if err := r.handleControl(ctx, frame); err != nil {
			reply.Type = v2TrialRefused
			reply.Reason = err.Error()
			_ = writeV2TrialControl(conn, reply, r.limits.MaxFrameBytes)
			// A refused command does not tear down an otherwise healthy
			// control channel; revocation and control loss have their own
			// close paths.
			continue
		}
		if err := writeV2TrialControl(conn, reply, r.limits.MaxFrameBytes); err != nil {
			return err
		}
	}
}

// ApplyControlFrame verifies a coordinator-signed control frame and applies it
// to the relay. The caller (for example the lab relay service) forwards only
// frames received on the private coordinator connection.
func (r *V2TrialRelay) ApplyControlFrame(ctx context.Context, frame V2TrialControlFrame) error {
	if r == nil {
		return errors.New("trial relay is unavailable")
	}
	if err := VerifyV2TrialControlFrame(frame, r.cfg.PublicKey); err != nil {
		return err
	}
	return r.handleControl(ctx, frame)
}

func (r *V2TrialRelay) handleControl(ctx context.Context, frame v2TrialControlFrame) error {
	if frame.Version != v2TrialControlVersion {
		return errors.New("unknown trial control version")
	}
	switch frame.Type {
	case v2TrialControlAuthorize:
		if frame.Grant == nil {
			return errors.New("trial authorization has no grant")
		}
		return r.authorize(ctx, *frame.Grant)
	case v2TrialControlRenew:
		if frame.Grant == nil {
			return errors.New("trial renewal has no grant")
		}
		return r.renew(ctx, *frame.Grant)
	case v2TrialControlRevoke:
		if !orderName.MatchString(frame.Session) || strings.TrimSpace(frame.Reason) == "" {
			return errors.New("invalid trial revocation")
		}
		return r.revoke(frame.Session, "revoked: "+frame.Reason)
	case v2TrialControlClose:
		if !orderName.MatchString(frame.Session) {
			return errors.New("invalid trial close")
		}
		return r.closeSession(frame.Session, "closed by coordinator")
	case v2TrialControlPing:
		return nil
	default:
		return errors.New("unknown trial control type")
	}
}

func (r *V2TrialRelay) authorize(ctx context.Context, grant V2TrialGrant) error {
	if err := VerifyV2TrialGrant(grant, r.cfg.PublicKey, r.now()); err != nil {
		return err
	}
	if !v2TrialContains(r.cfg.AllowedRelays, grant.Relay) || !v2TrialContains(r.cfg.AllowedOrigins, grant.Origin) {
		return errors.New("trial grant is outside the relay allowlist")
	}
	if err := r.checkStage(ctx, grant, "authorize"); err != nil {
		return fmt.Errorf("trial authorization check: %w", err)
	}
	if r.cfg.Check != nil {
		if err := r.cfg.Check(ctx, grant); err != nil {
			return fmt.Errorf("trial authorization check: %w", err)
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return errors.New("trial relay is closed")
	}
	if existing, ok := r.sessions[grant.Session]; ok {
		existing.mu.Lock()
		closed := existing.closed
		existing.mu.Unlock()
		if closed {
			return errors.New("trial session is already closed")
		}
		return errors.New("trial session is already authorized")
	}
	r.evictClosedLocked()
	if len(r.sessions) >= r.limits.MaxSessions {
		return errors.New("trial relay is at its session bound")
	}
	session := &v2TrialRelaySession{
		grant:     grant,
		pairReady: make(chan struct{}),
		done:      make(chan struct{}),
		access: V2TrialAccessRecord{
			Session: grant.Session, Principal: grant.Principal, Relay: grant.Relay,
			ViewerOrigin: grant.Origin, PackageDigest: grant.PackageDigest,
			InstructionsDigest: grant.InstructionsDigest, EvidenceDigest: grant.EvidenceDigest,
		},
	}
	r.sessions[grant.Session] = session
	return nil
}

func (r *V2TrialRelay) renew(ctx context.Context, grant V2TrialGrant) error {
	if err := VerifyV2TrialGrant(grant, r.cfg.PublicKey, r.now()); err != nil {
		return err
	}
	if !v2TrialContains(r.cfg.AllowedRelays, grant.Relay) || !v2TrialContains(r.cfg.AllowedOrigins, grant.Origin) {
		return errors.New("trial renewal is outside the relay allowlist")
	}
	r.mu.Lock()
	state, ok := r.sessions[grant.Session]
	r.mu.Unlock()
	if !ok {
		return errors.New("trial renewal names an unknown session")
	}
	state.mu.Lock()
	old := state.grant
	closed := state.closed
	state.mu.Unlock()
	if closed {
		return errors.New("trial session is already closed")
	}
	if !v2TrialSameBinding(old, grant) || !grant.ExpiresAt.After(old.ExpiresAt) {
		return errors.New("trial renewal does not extend the same session")
	}
	// Fresh checks must pass before the extension takes effect. A failed check
	// closes the stream rather than silently keeping the old grant alive.
	if err := r.checkStage(ctx, grant, "renew"); err != nil {
		_ = r.revoke(grant.Session, "renewal denied")
		return fmt.Errorf("trial renewal check: %w", err)
	}
	if r.cfg.Check != nil {
		if err := r.cfg.Check(ctx, grant); err != nil {
			_ = r.revoke(grant.Session, "renewal denied")
			return fmt.Errorf("trial renewal check: %w", err)
		}
	}
	state.mu.Lock()
	if !state.closed {
		state.grant = grant
		state.access.Relay = grant.Relay
		state.access.ViewerOrigin = grant.Origin
	}
	state.mu.Unlock()
	return nil
}

func v2TrialSameBinding(a, b V2TrialGrant) bool {
	return a.Version == b.Version && a.Project == b.Project && a.Order == b.Order && a.Session == b.Session &&
		a.Assignment == b.Assignment && a.Generation == b.Generation &&
		a.Principal == b.Principal && a.Role == b.Role && a.PackageDigest == b.PackageDigest &&
		a.InstructionsDigest == b.InstructionsDigest && a.EvidenceDigest == b.EvidenceDigest &&
		a.Relay == b.Relay && a.Origin == b.Origin && a.TicketDigest == b.TicketDigest &&
		a.AbsoluteDeadline.Equal(b.AbsoluteDeadline) && slices.Equal(a.Guests, b.Guests) &&
		slices.Equal(a.Fixtures, b.Fixtures)
}

func (r *V2TrialRelay) revoke(session, reason string) error {
	return r.closeSession(session, reason)
}

func (r *V2TrialRelay) closeSession(session, reason string) error {
	r.mu.Lock()
	state, ok := r.sessions[session]
	r.mu.Unlock()
	if !ok {
		return errors.New("unknown trial session")
	}
	r.closeState(state, reason)
	return nil
}

// Revoke closes one session because the reviewer lost entitlement.
func (r *V2TrialRelay) Revoke(session, reason string) error {
	if strings.TrimSpace(reason) == "" {
		reason = "revoked"
	}
	return r.revoke(session, "revoked: "+reason)
}

// CloseSession closes one session after an orderly coordinator decision.
func (r *V2TrialRelay) CloseSession(session, reason string) error {
	if strings.TrimSpace(reason) == "" {
		reason = "closed"
	}
	return r.closeSession(session, "closed: "+reason)
}

// Close closes every session and refuses new authorizations.
func (r *V2TrialRelay) Close(reason string) {
	r.mu.Lock()
	r.closed = true
	states := make([]*v2TrialRelaySession, 0, len(r.sessions))
	for _, state := range r.sessions {
		states = append(states, state)
	}
	r.mu.Unlock()
	for _, state := range states {
		r.closeState(state, "relay closed: "+reason)
	}
}

func (r *V2TrialRelay) closeAll(reason string) {
	r.mu.Lock()
	states := make([]*v2TrialRelaySession, 0, len(r.sessions))
	for _, state := range r.sessions {
		states = append(states, state)
	}
	r.mu.Unlock()
	for _, state := range states {
		r.closeState(state, reason)
	}
}

func (r *V2TrialRelay) evictClosedLocked() {
	if len(r.sessions) < r.limits.MaxSessions {
		return
	}
	for id, state := range r.sessions {
		state.mu.Lock()
		closed := state.closed
		state.mu.Unlock()
		if closed {
			delete(r.sessions, id)
		}
	}
}

func (r *V2TrialRelay) closeState(state *v2TrialRelaySession, reason string) {
	state.closeOnce.Do(func() {
		state.mu.Lock()
		state.closed = true
		state.reason = reason
		if !state.access.OpenedAt.IsZero() && state.access.ClosedAt.IsZero() {
			state.access.ClosedAt = r.now()
		}
		state.access.CloseReason = reason
		guest, viewer := state.guest, state.viewer
		state.mu.Unlock()
		close(state.done)
		if guest != nil {
			_ = guest.Close()
		}
		if viewer != nil {
			_ = viewer.Close()
		}
	})
}

// ServeGuest authenticates the outbound browser channel and passes its display
// frames to the viewer. It never accepts an inbound address, viewer protocol or
// gateway credential.
func (r *V2TrialRelay) ServeGuest(ctx context.Context, conn net.Conn) error {
	if conn == nil {
		return errors.New("trial guest channel requires a connection")
	}
	defer func() { _ = conn.Close() }()
	frame, err := v2TrialReadHandshake(conn, r.limits.MaxFrameBytes)
	if err != nil {
		return err
	}
	return r.serveGuestFrame(ctx, conn, frame)
}

func (r *V2TrialRelay) serveGuestFrame(ctx context.Context, conn net.Conn, frame v2TrialFrame) error {
	if frame.Type != v2TrialGuestHello {
		_ = r.refuseHandshake(conn, frame.Session, "guest channel requires the guest handshake")
		return fmt.Errorf("%w: guest channel requires the guest handshake", errV2TrialRefused)
	}
	r.mu.Lock()
	state, ok := r.sessions[frame.Session]
	r.mu.Unlock()
	if !ok {
		_ = r.refuseHandshake(conn, frame.Session, "unknown or closed trial session")
		return fmt.Errorf("%w: unknown or closed trial session", errV2TrialRefused)
	}
	if err := r.admitGuest(ctx, state, frame, conn); err != nil {
		_ = r.refuseHandshake(conn, frame.Session, err.Error())
		return errors.Join(errV2TrialRefused, err)
	}
	if err := writeV2TrialFrame(conn, v2TrialFrame{Version: v2TrialFrameVersion, Type: v2TrialGuestReady, Session: frame.Session}, r.limits.MaxFrameBytes); err != nil {
		r.closeState(state, "guest channel lost during handshake")
		return err
	}
	select {
	case <-state.pairReady:
	case <-state.done:
		return errors.New("trial session closed before the viewer attached")
	case <-ctx.Done():
		r.closeState(state, "guest channel cancelled")
		return ctx.Err()
	}
	return r.pump(ctx, state, conn, true)
}

// ServeViewer authenticates the reviewer's viewer and passes bounded input to
// the guest. Origin, session, package and fixture are checked here as well as
// on every frame.
func (r *V2TrialRelay) ServeViewer(ctx context.Context, conn net.Conn) error {
	if conn == nil {
		return errors.New("trial viewer channel requires a connection")
	}
	defer func() { _ = conn.Close() }()
	frame, err := v2TrialReadHandshake(conn, r.limits.MaxFrameBytes)
	if err != nil {
		return err
	}
	return r.serveViewerFrame(ctx, conn, frame)
}

func (r *V2TrialRelay) serveViewerFrame(ctx context.Context, conn net.Conn, frame v2TrialFrame) error {
	if frame.Type != v2TrialViewerHello {
		_ = r.refuseHandshake(conn, frame.Session, "viewer channel requires the viewer handshake")
		return fmt.Errorf("%w: viewer channel requires the viewer handshake", errV2TrialRefused)
	}
	r.mu.Lock()
	state, ok := r.sessions[frame.Session]
	r.mu.Unlock()
	if !ok {
		_ = r.refuseHandshake(conn, frame.Session, "unknown or closed trial session")
		return fmt.Errorf("%w: unknown or closed trial session", errV2TrialRefused)
	}
	if err := r.admitViewer(ctx, state, frame, conn); err != nil {
		_ = r.refuseHandshake(conn, frame.Session, err.Error())
		return errors.Join(errV2TrialRefused, err)
	}
	if err := writeV2TrialFrame(conn, v2TrialFrame{Version: v2TrialFrameVersion, Type: v2TrialViewerReady, Session: frame.Session}, r.limits.MaxFrameBytes); err != nil {
		r.closeState(state, "viewer channel lost during handshake")
		return err
	}
	select {
	case <-state.pairReady:
	case <-state.done:
		return errors.New("trial session closed before the guest attached")
	case <-ctx.Done():
		r.closeState(state, "viewer channel cancelled")
		return ctx.Err()
	}
	return r.pump(ctx, state, conn, false)
}

// ServeConnection reads the first handshake frame and routes it to the guest
// or viewer handler. The lab relay accepts every allowlisted TLS channel
// through this single dispatch.
func (r *V2TrialRelay) ServeConnection(ctx context.Context, conn net.Conn) error {
	if conn == nil {
		return errors.New("trial relay connection is nil")
	}
	frame, err := v2TrialReadHandshake(conn, r.limits.MaxFrameBytes)
	if err != nil {
		_ = conn.Close()
		return err
	}
	switch frame.Type {
	case v2TrialGuestHello:
		defer func() { _ = conn.Close() }()
		return r.serveGuestFrame(ctx, conn, frame)
	case v2TrialViewerHello:
		defer func() { _ = conn.Close() }()
		return r.serveViewerFrame(ctx, conn, frame)
	default:
		_ = r.refuseHandshake(conn, frame.Session, "unknown trial channel handshake")
		_ = conn.Close()
		return fmt.Errorf("%w: unknown trial channel handshake", errV2TrialRefused)
	}
}

func (r *V2TrialRelay) admitGuest(ctx context.Context, state *v2TrialRelaySession, hello v2TrialFrame, conn net.Conn) error {
	state.mu.Lock()
	grant := state.grant
	closed := state.closed
	already := state.guestSeen
	state.mu.Unlock()
	if closed {
		return errors.New("trial session is closed")
	}
	if already {
		return errors.New("trial session already has a guest channel")
	}
	if hello.Version != v2TrialFrameVersion || !orderName.MatchString(hello.Session) || hello.Session != grant.Session {
		return errors.New("guest channel is for another session")
	}
	if r.cfg.CheckGuest == nil && !v2TrialContains(grant.Guests, hello.Guest) {
		return errors.New("guest channel names an unbound guest")
	}
	if v2TrialRef(hello.Fixture) != nil || !v2TrialContains(grant.Fixtures, hello.Fixture) {
		return errors.New("guest channel requests a fixture outside the grant")
	}
	if hello.Ticket == "" || len(hello.Ticket) > 512 ||
		subtle.ConstantTimeCompare([]byte(v2TrialTicketDigest(hello.Ticket)), []byte(grant.TicketDigest)) != 1 {
		return errors.New("guest channel has an invalid ticket")
	}
	if err := VerifyV2TrialGrant(grant, r.cfg.PublicKey, r.now()); err != nil {
		return err
	}
	if r.cfg.AttachGuest != nil {
		if err := r.cfg.AttachGuest(ctx, grant, hello.Guest); err != nil {
			return fmt.Errorf("trial guest attach refused: %w", err)
		}
	}
	if err := r.checkStage(ctx, grant, "attach"); err != nil {
		return fmt.Errorf("trial entitlement check: %w", err)
	}
	if r.cfg.Check != nil {
		if err := r.cfg.Check(ctx, grant); err != nil {
			return fmt.Errorf("trial entitlement check: %w", err)
		}
	}
	if r.cfg.CheckGuest != nil {
		if err := r.cfg.CheckGuest(ctx, grant, hello.Guest); err != nil {
			return fmt.Errorf("trial guest check: %w", err)
		}
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.closed || state.guestSeen {
		return errors.New("trial guest channel is no longer admissible")
	}
	state.guestSeen = true
	state.guest = conn
	state.access.Guest = hello.Guest
	state.access.Fixture = hello.Fixture
	state.openLocked(r.now())
	return nil
}

func (r *V2TrialRelay) admitViewer(ctx context.Context, state *v2TrialRelaySession, hello v2TrialFrame, conn net.Conn) error {
	state.mu.Lock()
	grant := state.grant
	closed := state.closed
	already := state.viewerSeen
	state.mu.Unlock()
	if closed {
		return errors.New("trial session is closed")
	}
	if already {
		return errors.New("trial session already has a viewer channel")
	}
	if hello.Version != v2TrialFrameVersion || hello.Session != grant.Session {
		return errors.New("viewer channel is for another session")
	}
	if origin, err := v2TrialOrigin(hello.Origin); err != nil || origin != grant.Origin || origin != hello.Origin {
		return errors.New("viewer channel has the wrong origin")
	}
	if !v2TrialContains(grant.Fixtures, hello.Fixture) {
		return errors.New("viewer channel requests a fixture outside the grant")
	}
	if hello.PackageDigest != grant.PackageDigest || hello.InstructionsDigest != grant.InstructionsDigest ||
		hello.EvidenceDigest != grant.EvidenceDigest {
		return errors.New("viewer channel is bound to another package or evidence")
	}
	if hello.Principal == "" || hello.Principal != grant.Principal {
		return errors.New("viewer channel names another reviewer")
	}
	if grant.Assignment != "" && hello.Assignment != grant.Assignment {
		return errors.New("viewer channel names another assignment")
	}
	if hello.ViewerAssertion == nil {
		return errors.New("viewer channel requires the coordinator viewer assertion")
	}
	assertion := *hello.ViewerAssertion
	if err := VerifyV2TrialViewerAssertion(assertion, r.cfg.PublicKey, r.now()); err != nil {
		return fmt.Errorf("viewer channel assertion: %w", err)
	}
	if assertion.Project != grant.Project || assertion.Order != grant.Order ||
		assertion.Session != grant.Session || assertion.Assignment != grant.Assignment ||
		assertion.Reviewer != grant.Principal ||
		assertion.Generation != grant.Generation || assertion.PackageDigest != grant.PackageDigest ||
		assertion.InstructionsDigest != grant.InstructionsDigest || assertion.EvidenceDigest != grant.EvidenceDigest ||
		assertion.Relay != grant.Relay || assertion.Origin != grant.Origin {
		return errors.New("viewer channel assertion does not bind the current grant")
	}
	if err := VerifyV2TrialGrant(grant, r.cfg.PublicKey, r.now()); err != nil {
		return err
	}
	if err := r.checkStage(ctx, grant, "attach"); err != nil {
		return fmt.Errorf("trial entitlement check: %w", err)
	}
	if r.cfg.Check != nil {
		if err := r.cfg.Check(ctx, grant); err != nil {
			return fmt.Errorf("trial entitlement check: %w", err)
		}
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.closed || state.viewerSeen {
		return errors.New("trial viewer channel is no longer admissible")
	}
	state.viewerSeen = true
	state.viewer = conn
	state.access.ViewerOrigin = hello.Origin
	state.access.Fixture = hello.Fixture
	state.openLocked(r.now())
	return nil
}

func (s *v2TrialRelaySession) openLocked(now time.Time) {
	if s.guestSeen && s.viewerSeen && s.access.OpenedAt.IsZero() {
		s.access.OpenedAt = now
		s.lastFrame = now
		s.windowStart = now
		s.pairOnce.Do(func() { close(s.pairReady) })
	}
}

func (r *V2TrialRelay) pump(ctx context.Context, state *v2TrialRelaySession, conn net.Conn, fromGuest bool) error {
	direction := "viewer"
	if fromGuest {
		direction = "guest"
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	defer r.closeState(state, direction+" channel closed")
	for {
		deadline := r.pumpDeadline(state)
		if deadline.IsZero() {
			r.closeState(state, "trial session deadline expired")
			return errors.New("trial session deadline expired")
		}
		_ = conn.SetReadDeadline(deadline)
		frame, err := readV2TrialFrame(conn, r.limits.MaxFrameBytes)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			r.closeState(state, err.Error())
			return err
		}
		if frame.Type == V2TrialFrameClose {
			return nil
		}
		if err := r.forward(ctx, state, frame, fromGuest); err != nil {
			r.closeState(state, err.Error())
			return err
		}
	}
}

func (r *V2TrialRelay) pumpDeadline(state *v2TrialRelaySession) time.Time {
	now := r.now()
	state.mu.Lock()
	grant := state.grant
	state.mu.Unlock()
	idle := time.Duration(grant.IdleSeconds) * time.Second
	deadline := time.Now().Add(idle)
	remaining := grant.ExpiresAt.Sub(now)
	if remaining <= 0 {
		return time.Time{}
	}
	if remaining < idle {
		deadline = time.Now().Add(remaining)
	}
	return deadline
}

func (r *V2TrialRelay) forward(ctx context.Context, state *v2TrialRelaySession, frame v2TrialFrame, fromGuest bool) error {
	state.mu.Lock()
	grant := state.grant
	peer := state.guest
	if fromGuest {
		peer = state.viewer
	}
	state.mu.Unlock()
	if peer == nil {
		return errors.New("trial peer is not attached")
	}
	if err := v2TrialValidateFrame(frame, fromGuest, grant, r.limits); err != nil {
		return err
	}
	if err := r.checkStage(ctx, grant, "frame"); err != nil {
		return fmt.Errorf("trial entitlement check: %w", err)
	}
	if r.cfg.Check != nil {
		if err := r.cfg.Check(ctx, grant); err != nil {
			return fmt.Errorf("trial entitlement check: %w", err)
		}
	}
	raw, err := json.Marshal(frame)
	if err != nil {
		return err
	}
	now := r.now()
	state.mu.Lock()
	if err := state.admitLocked(grant, now, len(raw), r.limits); err != nil {
		state.mu.Unlock()
		return err
	}
	if fromGuest {
		state.access.DisplayFrames++
	} else {
		state.access.InputFrames++
	}
	state.mu.Unlock()
	return writeV2TrialFrameBody(peer, raw, r.limits.MaxFrameBytes)
}

func (s *v2TrialRelaySession) admitLocked(grant V2TrialGrant, now time.Time, size int, limits V2TrialLimits) error {
	if s.closed {
		return errors.New("trial session is closed")
	}
	if now.After(grant.AbsoluteDeadline) || !now.Before(grant.ExpiresAt) {
		return errors.New("trial session deadline expired")
	}
	if !s.lastFrame.IsZero() && now.Sub(s.lastFrame) > time.Duration(grant.IdleSeconds)*time.Second {
		return errors.New("trial session idle deadline expired")
	}
	if s.windowStart.IsZero() || now.Sub(s.windowStart) >= time.Second {
		s.windowStart = now
		s.windowFrame = 0
		s.windowBytes = 0
	}
	if s.windowFrame >= limits.MaxFramesPerSecond || s.windowBytes+size > limits.MaxBytesPerSecond {
		return errors.New("trial session frame rate exceeded")
	}
	s.windowFrame++
	s.windowBytes += size
	s.lastFrame = now
	if s.access.OpenedAt.IsZero() {
		s.access.OpenedAt = now
	}
	return nil
}

func (r *V2TrialRelay) refuseHandshake(conn net.Conn, session, reason string) error {
	return writeV2TrialFrame(conn, v2TrialFrame{
		Version: v2TrialFrameVersion, Type: v2TrialRefused, Session: session, Reason: reason,
	}, r.limits.MaxFrameBytes)
}

// Access returns a copy of the relay access record.
func (r *V2TrialRelay) Access(session string) (V2TrialAccessRecord, error) {
	var record V2TrialAccessRecord
	r.mu.Lock()
	state, ok := r.sessions[session]
	r.mu.Unlock()
	if !ok {
		return record, errors.New("unknown trial session")
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	return state.access, nil
}

// WaitAccess blocks until the session closes and returns its access record.
func (r *V2TrialRelay) WaitAccess(ctx context.Context, session string) (V2TrialAccessRecord, error) {
	r.mu.Lock()
	state, ok := r.sessions[session]
	r.mu.Unlock()
	if !ok {
		return V2TrialAccessRecord{}, errors.New("unknown trial session")
	}
	select {
	case <-state.done:
	case <-ctx.Done():
		return V2TrialAccessRecord{}, ctx.Err()
	}
	return r.Access(session)
}

// V2TrialTransport is the execution-worker side of KTD9. It starts only the
// outbound authenticated browser channel and performs metered teardown. It
// never listens for inbound connections and never returns a guest preview URL.
type V2TrialTransport struct {
	RelayAddress  string
	AllowedRelays []string
	Limits        V2TrialLimits
	// Dial is the trusted channel seam. When it is nil, the transport dials
	// the relay itself and refuses a non-loopback plaintext channel: TLS is
	// required for any remote relay because the guest ticket is a bearer
	// credential.
	TLS      *tls.Config
	Dial     func(context.Context, string, string) (net.Conn, error)
	Provider sandbox.Provider
	Now      func() time.Time

	launchWired bool
	launch      func(context.Context, V2TrialLaunchRequest) (V2TrialReceipt, error)
}

// V2TrialViewerTransport is the gateway-side viewer bridge client. It opens
// one allowlisted relay channel, enforces TLS for non-loopback relays and
// performs the reviewer-bound viewer handshake.
type V2TrialViewerTransport struct {
	RelayAddress   string
	AllowedRelays  []string
	AllowedOrigins []string
	Limits         V2TrialLimits
	TLS            *tls.Config
	Dial           func(context.Context, string, string) (net.Conn, error)
}

// OpenViewer dials the allowlisted relay and completes the viewer handshake.
func (t *V2TrialViewerTransport) OpenViewer(ctx context.Context, hello V2TrialViewerHello) (*V2TrialViewerConn, error) {
	if t == nil {
		return nil, errors.New("trial viewer transport is unavailable")
	}
	limits := t.Limits
	if limits == (V2TrialLimits{}) {
		limits = defaultV2TrialLimits()
	}
	if err := limits.validate(); err != nil {
		return nil, err
	}
	relay, err := v2TrialRelayAddress(t.RelayAddress)
	if err != nil {
		return nil, err
	}
	if len(t.AllowedRelays) == 0 || !v2TrialContains(t.AllowedRelays, relay) {
		return nil, fmt.Errorf("%w: relay is not allowlisted", errV2TrialRefused)
	}
	origin, err := v2TrialOrigin(hello.Origin)
	if err != nil || origin != hello.Origin {
		return nil, errV2TrialRefused
	}
	if len(t.AllowedOrigins) != 0 && !v2TrialContains(t.AllowedOrigins, origin) {
		return nil, fmt.Errorf("%w: viewer origin is not allowlisted", errV2TrialRefused)
	}
	if err := hello.validate(); err != nil {
		return nil, err
	}
	dial := t.Dial
	if dial == nil {
		host, _, splitErr := net.SplitHostPort(relay)
		if splitErr != nil {
			return nil, splitErr
		}
		if !v2TrialLoopback(host) && t.TLS == nil {
			return nil, errors.New("non-loopback trial relay requires TLS")
		}
		dial = (&net.Dialer{}).DialContext
	}
	conn, err := dial(ctx, "tcp", relay)
	if err != nil {
		return nil, fmt.Errorf("open viewer trial channel: %w", err)
	}
	if t.Dial == nil && t.TLS != nil {
		host, _, splitErr := net.SplitHostPort(relay)
		if splitErr != nil {
			_ = conn.Close()
			return nil, splitErr
		}
		config := t.TLS.Clone()
		if config.ServerName == "" {
			config.ServerName = host
		}
		tlsConn := tls.Client(conn, config)
		if err = tlsConn.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("authenticate trial relay: %w", err)
		}
		conn = tlsConn
	}
	viewer := NewV2TrialViewerConn(conn, hello.Session, limits)
	if err := viewer.Handshake(hello); err != nil {
		_ = viewer.Close()
		return nil, err
	}
	return viewer, nil
}

// V2TrialLaunchRequest is reserved for the production trial launch wiring.
type V2TrialLaunchRequest struct {
	Session string `json:"session"`
	Order   string `json:"order"`
	Guest   string `json:"guest"`
	Relay   string `json:"relay"`
	Origin  string `json:"origin"`
	Fixture string `json:"fixture"`
}

// Launch is intentionally unreachable in this build. A future production wiring
// sets launchWired and launch only after the coordinator, package transfer and
// cleanup authority exist.
func (t *V2TrialTransport) Launch(ctx context.Context, request V2TrialLaunchRequest) (V2TrialReceipt, error) {
	if t == nil || !t.launchWired || t.launch == nil {
		return V2TrialReceipt{}, errV2TrialNotWired
	}
	return t.launch(ctx, request)
}

func (t *V2TrialTransport) now() time.Time {
	if t != nil && t.Now != nil {
		return t.Now().UTC()
	}
	return time.Now().UTC()
}

func (t *V2TrialTransport) limits() (V2TrialLimits, error) {
	if t == nil {
		return V2TrialLimits{}, errors.New("missing trial transport")
	}
	limits := t.Limits
	if limits == (V2TrialLimits{}) {
		limits = defaultV2TrialLimits()
	}
	if err := limits.validate(); err != nil {
		return V2TrialLimits{}, err
	}
	return limits, nil
}

// OpenGuest starts the disposable browser's outbound authenticated channel. The
// guest is given its one-time ticket and the allowlisted relay address only.
func (t *V2TrialTransport) OpenGuest(ctx context.Context, hello V2TrialGuestHello) (*V2TrialGuestConn, error) {
	limits, err := t.limits()
	if err != nil {
		return nil, err
	}
	relay, err := v2TrialRelayAddress(t.RelayAddress)
	if err != nil {
		return nil, err
	}
	if len(t.AllowedRelays) == 0 || !v2TrialContains(t.AllowedRelays, relay) {
		return nil, fmt.Errorf("%w: relay is not allowlisted", errV2TrialRefused)
	}
	if err := hello.validate(); err != nil {
		return nil, err
	}
	dial := t.Dial
	if dial == nil {
		host, _, err := net.SplitHostPort(relay)
		if err != nil {
			return nil, err
		}
		if !v2TrialLoopback(host) && t.TLS == nil {
			return nil, errors.New("non-loopback trial relay requires TLS")
		}
		dial = (&net.Dialer{}).DialContext
	}
	conn, err := dial(ctx, "tcp", relay)
	if err != nil {
		return nil, fmt.Errorf("open outbound trial channel: %w", err)
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if t.Dial == nil && t.TLS != nil {
		host, _, splitErr := net.SplitHostPort(relay)
		if splitErr != nil {
			_ = conn.Close()
			return nil, splitErr
		}
		config := t.TLS.Clone()
		if config.ServerName == "" {
			config.ServerName = host
		}
		tlsConn := tls.Client(conn, config)
		if err = tlsConn.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("authenticate trial relay: %w", err)
		}
		conn = tlsConn
	}
	frame := v2TrialFrame{
		Version: v2TrialFrameVersion, Type: v2TrialGuestHello,
		Session: hello.Session, Guest: hello.Guest, Fixture: hello.Fixture, Ticket: hello.Ticket,
	}
	_ = conn.SetDeadline(time.Now().Add(v2TrialHandshake))
	defer func() { _ = conn.SetDeadline(time.Time{}) }()
	if err := writeV2TrialFrame(conn, frame, limits.MaxFrameBytes); err != nil {
		_ = conn.Close()
		return nil, err
	}
	ready, err := readV2TrialFrame(conn, limits.MaxFrameBytes)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	if ready.Type == v2TrialRefused {
		_ = conn.Close()
		return nil, fmt.Errorf("%w: %s", errV2TrialRefused, ready.Reason)
	}
	if ready.Type != v2TrialGuestReady || ready.Session != hello.Session {
		_ = conn.Close()
		return nil, errors.New("trial relay did not accept the guest channel")
	}
	return &V2TrialGuestConn{conn: conn, limits: limits, session: hello.Session, fixture: hello.Fixture}, nil
}

func v2TrialLoopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsLoopback()
}

// Teardown destroys the trial's owned guests and verifies the inventory. An
// unconfirmed destroy is recorded as uncertain, not as clean cleanup.
func (t *V2TrialTransport) Teardown(ctx context.Context, session string, guests []string) (V2TrialTeardownRecord, error) {
	record := V2TrialTeardownRecord{Session: session, Guests: slices.Clone(guests), AttemptedAt: t.now()}
	if !orderName.MatchString(session) || len(guests) == 0 || len(guests) > 16 {
		record.Uncertainty = "invalid trial teardown request"
		return record, errors.New("invalid trial teardown request")
	}
	seen := map[string]bool{}
	for _, guest := range guests {
		if v2TrialRef(guest) != nil || seen[guest] {
			record.Uncertainty = "invalid trial guest binding"
			return record, errors.New("invalid trial guest binding")
		}
		seen[guest] = true
	}
	if t == nil || t.Provider == nil {
		record.Uncertainty = "no Cube provider is wired for trial teardown"
		return record, errors.New("trial teardown requires a Cube provider")
	}
	var failures []error
	for _, guest := range guests {
		if err := t.Provider.Destroy(ctx, guest); err != nil {
			failures = append(failures, fmt.Errorf("destroy trial guest %s: %w", guest, err))
		}
	}
	live, listErr := t.Provider.List(ctx)
	if listErr != nil {
		failures = append(failures, fmt.Errorf("inspect trial inventory: %w", listErr))
	}
	record.Destroyed = len(failures) == 0
	remaining := map[string]bool{}
	for _, info := range live {
		if seen[info.ID] {
			remaining[info.ID] = true
			record.Remaining = append(record.Remaining, info.ID)
		}
	}
	if len(failures) == 0 && len(record.Remaining) == 0 && listErr == nil {
		record.Confirmed = true
	}
	if !record.Confirmed {
		if len(record.Remaining) > 0 {
			record.Uncertainty = "trial guests remain in the Cube inventory"
		} else {
			record.Uncertainty = "trial teardown could not be confirmed"
		}
		if len(failures) > 0 {
			record.Uncertainty = failures[0].Error()
		}
	}
	return record, errors.Join(failures...)
}

// V2TrialGuestConn is the browser-facing side of the outbound channel. It only
// sends display/export frames and reads bounded input.
type V2TrialGuestConn struct {
	conn    net.Conn
	limits  V2TrialLimits
	session string
	fixture string
}

func (c *V2TrialGuestConn) SendDisplay(text string) error {
	if c == nil || c.conn == nil {
		return errors.New("trial guest channel is closed")
	}
	if !v2TrialPlainText(text, c.limits.MaxFrameBytes) || text == "" {
		return errors.New("invalid trial display text")
	}
	return writeV2TrialFrame(c.conn, v2TrialFrame{
		Version: v2TrialFrameVersion, Type: V2TrialFrameDisplay,
		Session: c.session, Fixture: c.fixture, Text: text,
	}, c.limits.MaxFrameBytes)
}

func (c *V2TrialGuestConn) SendExport(raw []byte) error {
	if c == nil || c.conn == nil {
		return errors.New("trial guest channel is closed")
	}
	text, err := RenderV2TrialCSV(raw, c.limits.MaxExportBytes)
	if err != nil {
		return err
	}
	return writeV2TrialFrame(c.conn, v2TrialFrame{
		Version: v2TrialFrameVersion, Type: V2TrialFrameExport,
		Session: c.session, Fixture: c.fixture, Text: text,
	}, c.limits.MaxFrameBytes)
}

func (c *V2TrialGuestConn) ReadInput() (V2TrialInput, error) {
	var input V2TrialInput
	if c == nil || c.conn == nil {
		return input, errors.New("trial guest channel is closed")
	}
	frame, err := readV2TrialFrame(c.conn, c.limits.MaxFrameBytes)
	if err != nil {
		return input, err
	}
	switch frame.Type {
	case V2TrialFrameKey:
		return V2TrialInput{Type: frame.Type, Text: frame.Text}, nil
	case V2TrialFramePointer:
		return V2TrialInput{Type: frame.Type, X: frame.X, Y: frame.Y}, nil
	case V2TrialFrameClose:
		return input, io.EOF
	case v2TrialRefused:
		return input, fmt.Errorf("%w: %s", errV2TrialRefused, frame.Reason)
	default:
		return input, fmt.Errorf("%w: unexpected guest frame %q", errV2TrialRefused, frame.Type)
	}
}

func (c *V2TrialGuestConn) Close() error {
	if c == nil || c.conn == nil {
		return nil
	}
	return c.conn.Close()
}

// V2TrialViewerConn is the reviewer-facing side. The viewer origin is bound in
// the handshake and cannot be changed by a later frame.
type V2TrialViewerConn struct {
	conn    net.Conn
	limits  V2TrialLimits
	session string
}

// NewV2TrialViewerConn wraps one viewer-side connection.
func NewV2TrialViewerConn(conn net.Conn, session string, limits V2TrialLimits) *V2TrialViewerConn {
	if limits == (V2TrialLimits{}) {
		limits = defaultV2TrialLimits()
	}
	return &V2TrialViewerConn{conn: conn, limits: limits, session: session}
}

// Handshake binds the origin, session, package and fixture before streaming.
func (c *V2TrialViewerConn) Handshake(hello V2TrialViewerHello) error {
	if c == nil || c.conn == nil {
		return errors.New("trial viewer channel is closed")
	}
	if hello.Session != c.session {
		return errors.New("trial viewer handshake names another session")
	}
	if err := hello.validate(); err != nil {
		return err
	}
	_ = c.conn.SetDeadline(time.Now().Add(v2TrialHandshake))
	defer func() { _ = c.conn.SetDeadline(time.Time{}) }()
	if err := writeV2TrialFrame(c.conn, v2TrialFrame{
		Version: v2TrialFrameVersion, Type: v2TrialViewerHello,
		Session: hello.Session, Origin: hello.Origin, Fixture: hello.Fixture,
		Principal: hello.Principal, Assignment: hello.Assignment,
		PackageDigest: hello.PackageDigest, InstructionsDigest: hello.InstructionsDigest,
		EvidenceDigest: hello.EvidenceDigest, ViewerAssertion: &hello.ViewerAssertion,
	}, c.limits.MaxFrameBytes); err != nil {
		return err
	}
	ready, err := readV2TrialFrame(c.conn, c.limits.MaxFrameBytes)
	if err != nil {
		return err
	}
	if ready.Type == v2TrialRefused {
		return fmt.Errorf("%w: %s", errV2TrialRefused, ready.Reason)
	}
	if ready.Type != v2TrialViewerReady || ready.Session != c.session {
		return errors.New("trial relay did not accept the viewer channel")
	}
	return nil
}

func (c *V2TrialViewerConn) SendKey(text string) error {
	if c == nil || c.conn == nil {
		return errors.New("trial viewer channel is closed")
	}
	if text == "" || len(text) > c.limits.MaxInputBytes || !v2TrialPlainText(text, c.limits.MaxInputBytes) {
		return errors.New("invalid trial keyboard input")
	}
	return writeV2TrialFrame(c.conn, v2TrialFrame{
		Version: v2TrialFrameVersion, Type: V2TrialFrameKey, Session: c.session, Text: text,
	}, c.limits.MaxFrameBytes)
}

func (c *V2TrialViewerConn) SendPointer(x, y int) error {
	if c == nil || c.conn == nil {
		return errors.New("trial viewer channel is closed")
	}
	if x < 0 || y < 0 || x >= c.limits.MaxWidth || y >= c.limits.MaxHeight {
		return errors.New("trial pointer input is outside the display")
	}
	return writeV2TrialFrame(c.conn, v2TrialFrame{
		Version: v2TrialFrameVersion, Type: V2TrialFramePointer, Session: c.session, X: x, Y: y,
	}, c.limits.MaxFrameBytes)
}

func (c *V2TrialViewerConn) ReadDisplay() (V2TrialDisplay, error) {
	var display V2TrialDisplay
	if c == nil || c.conn == nil {
		return display, errors.New("trial viewer channel is closed")
	}
	frame, err := readV2TrialFrame(c.conn, c.limits.MaxFrameBytes)
	if err != nil {
		return display, err
	}
	switch frame.Type {
	case V2TrialFrameDisplay, V2TrialFrameExport:
		return V2TrialDisplay{Type: frame.Type, Fixture: frame.Fixture, Text: frame.Text}, nil
	case V2TrialFrameClose:
		return display, io.EOF
	case v2TrialRefused:
		return display, fmt.Errorf("%w: %s", errV2TrialRefused, frame.Reason)
	default:
		return display, fmt.Errorf("%w: unexpected viewer frame %q", errV2TrialRefused, frame.Type)
	}
}

func (c *V2TrialViewerConn) Close() error {
	if c == nil || c.conn == nil {
		return nil
	}
	return c.conn.Close()
}

// V2TrialControlClient is the coordinator's private control connection.
type V2TrialControlClient struct {
	conn   net.Conn
	limits V2TrialLimits
	key    ed25519.PrivateKey
}

// NewV2TrialControlClient wraps the private coordinator connection.
func NewV2TrialControlClient(conn net.Conn, limits V2TrialLimits) *V2TrialControlClient {
	if limits == (V2TrialLimits{}) {
		limits = defaultV2TrialLimits()
	}
	return &V2TrialControlClient{conn: conn, limits: limits}
}

// NewSignedV2TrialControlClient signs every frame with the coordinator key.
// Only the coordinator process holds this private key; the relay receives the
// corresponding public key in its pinned configuration.
func NewSignedV2TrialControlClient(conn net.Conn, key ed25519.PrivateKey, limits V2TrialLimits) *V2TrialControlClient {
	client := NewV2TrialControlClient(conn, limits)
	client.key = key
	return client
}

func (c *V2TrialControlClient) send(frame v2TrialControlFrame) error {
	if c == nil || c.conn == nil {
		return errors.New("trial control channel is closed")
	}
	if len(c.key) == ed25519.PrivateKeySize {
		if err := frame.Sign(c.key); err != nil {
			return err
		}
	}
	_ = c.conn.SetDeadline(time.Now().Add(v2TrialWriteTimeout))
	defer func() { _ = c.conn.SetDeadline(time.Time{}) }()
	if err := writeV2TrialControl(c.conn, frame, c.limits.MaxFrameBytes); err != nil {
		return err
	}
	ack, err := readV2TrialControl(c.conn, c.limits.MaxFrameBytes)
	if err != nil {
		return err
	}
	if ack.Type == v2TrialRefused {
		return fmt.Errorf("%w: %s", errV2TrialRefused, ack.Reason)
	}
	if ack.Type != v2TrialControlAck {
		return errors.New("trial coordinator did not acknowledge")
	}
	return nil
}

func (c *V2TrialControlClient) Authorize(grant V2TrialGrant) error {
	return c.send(v2TrialControlFrame{Version: v2TrialControlVersion, Type: v2TrialControlAuthorize, Grant: &grant})
}

func (c *V2TrialControlClient) Renew(grant V2TrialGrant) error {
	return c.send(v2TrialControlFrame{Version: v2TrialControlVersion, Type: v2TrialControlRenew, Grant: &grant})
}

func (c *V2TrialControlClient) Revoke(session, reason string) error {
	return c.send(v2TrialControlFrame{Version: v2TrialControlVersion, Type: v2TrialControlRevoke, Session: session, Reason: reason})
}

func (c *V2TrialControlClient) CloseSession(session, reason string) error {
	return c.send(v2TrialControlFrame{Version: v2TrialControlVersion, Type: v2TrialControlClose, Session: session, Reason: reason})
}

func (c *V2TrialControlClient) Ping() error {
	return c.send(v2TrialControlFrame{Version: v2TrialControlVersion, Type: v2TrialControlPing})
}

func (c *V2TrialControlClient) Close() error {
	if c == nil || c.conn == nil {
		return nil
	}
	return c.conn.Close()
}

// v2TrialHandshake reads and validates the first frame's envelope only. The
// protocol-specific admission happens after the session lookup.
func v2TrialReadHandshake(conn net.Conn, max int) (v2TrialFrame, error) {
	_ = conn.SetReadDeadline(time.Now().Add(v2TrialHandshake))
	defer func() { _ = conn.SetReadDeadline(time.Time{}) }()
	return readV2TrialFrame(conn, max)
}

func writeV2TrialFrame(conn net.Conn, frame v2TrialFrame, max int) error {
	raw, err := json.Marshal(frame)
	if err != nil {
		return err
	}
	return writeV2TrialFrameBody(conn, raw, max)
}

func writeV2TrialFrameBody(conn net.Conn, body []byte, max int) error {
	if max <= 0 {
		max = v2TrialDefaultFrameBytes
	}
	if len(body) == 0 || len(body) > max {
		return errV2TrialFrameTooLarge
	}
	var header [4]byte
	binary.BigEndian.PutUint32(header[:], uint32(len(body)))
	_ = conn.SetWriteDeadline(time.Now().Add(v2TrialWriteTimeout))
	if err := v2TrialWriteAll(conn, header[:]); err != nil {
		return err
	}
	return v2TrialWriteAll(conn, body)
}

func v2TrialWriteAll(conn net.Conn, data []byte) error {
	for len(data) > 0 {
		n, err := conn.Write(data)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}

func readV2TrialFrame(conn net.Conn, max int) (v2TrialFrame, error) {
	var frame v2TrialFrame
	body, err := readV2TrialBody(conn, max)
	if err != nil {
		return frame, err
	}
	if err = decodeV2TrialJSON(body, &frame); err != nil {
		return frame, err
	}
	return frame, nil
}

func readV2TrialBody(conn net.Conn, max int) ([]byte, error) {
	if max <= 0 {
		max = v2TrialDefaultFrameBytes
	}
	var header [4]byte
	if _, err := io.ReadFull(conn, header[:]); err != nil {
		return nil, err
	}
	size := int(binary.BigEndian.Uint32(header[:]))
	if size == 0 || size > max {
		return nil, errV2TrialFrameTooLarge
	}
	body := make([]byte, size)
	if _, err := io.ReadFull(conn, body); err != nil {
		return nil, err
	}
	return body, nil
}

func writeV2TrialControl(conn net.Conn, frame v2TrialControlFrame, max int) error {
	raw, err := json.Marshal(frame)
	if err != nil {
		return err
	}
	return writeV2TrialFrameBody(conn, raw, max)
}

func readV2TrialControl(conn net.Conn, max int) (v2TrialControlFrame, error) {
	var frame v2TrialControlFrame
	body, err := readV2TrialBody(conn, max)
	if err != nil {
		return frame, err
	}
	if err = decodeV2TrialJSON(body, &frame); err != nil {
		return frame, err
	}
	return frame, nil
}

func decodeV2TrialJSON(body []byte, dst any) error {
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(dst); err != nil {
		return err
	}
	var extra json.RawMessage
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("trial frame has trailing data")
	}
	return nil
}

func v2TrialValidateFrame(frame v2TrialFrame, fromGuest bool, grant V2TrialGrant, limits V2TrialLimits) error {
	if frame.Version != v2TrialFrameVersion {
		return fmt.Errorf("%w: unknown trial frame version", errV2TrialRefused)
	}
	if frame.Session != grant.Session {
		return fmt.Errorf("%w: cross-session input or display", errV2TrialRefused)
	}
	switch frame.Type {
	case V2TrialFrameDisplay:
		if !fromGuest {
			return fmt.Errorf("%w: display frame from the viewer", errV2TrialRefused)
		}
		if frame.Text == "" || !v2TrialPlainText(frame.Text, limits.MaxFrameBytes) {
			return fmt.Errorf("%w: invalid display text", errV2TrialRefused)
		}
		if frame.Fixture != "" && !v2TrialContains(grant.Fixtures, frame.Fixture) {
			return fmt.Errorf("%w: display names an out-of-fixture view", errV2TrialRefused)
		}
	case V2TrialFrameExport:
		if !fromGuest {
			return fmt.Errorf("%w: export frame from the viewer", errV2TrialRefused)
		}
		if !v2TrialContains(grant.Fixtures, frame.Fixture) {
			return fmt.Errorf("%w: export is outside the permitted fixture", errV2TrialRefused)
		}
		if frame.Text == "" || !v2TrialPlainText(frame.Text, limits.MaxExportBytes) {
			return fmt.Errorf("%w: invalid export text", errV2TrialRefused)
		}
	case V2TrialFrameKey:
		if fromGuest {
			return fmt.Errorf("%w: keyboard input from the guest", errV2TrialRefused)
		}
		if frame.Text == "" || len(frame.Text) > limits.MaxInputBytes || !v2TrialPlainText(frame.Text, limits.MaxInputBytes) {
			return fmt.Errorf("%w: invalid keyboard input", errV2TrialRefused)
		}
	case V2TrialFramePointer:
		if fromGuest {
			return fmt.Errorf("%w: pointer input from the guest", errV2TrialRefused)
		}
		if frame.X < 0 || frame.Y < 0 || frame.X >= limits.MaxWidth || frame.Y >= limits.MaxHeight {
			return fmt.Errorf("%w: pointer input is outside the display", errV2TrialRefused)
		}
	case V2TrialFrameClose:
	default:
		// Clipboard, file, download, control and decision frames never travel
		// on the display path.
		return fmt.Errorf("%w: unsupported trial frame type %q", errV2TrialRefused, frame.Type)
	}
	return nil
}

// ValidateV2TrialRelayAddress exposes the relay address grammar to the lab
// relay configuration without exporting the internal frame types.
func ValidateV2TrialRelayAddress(raw string) error {
	_, err := v2TrialRelayAddress(raw)
	return err
}

// ValidateV2TrialOrigin exposes the trial origin grammar (HTTPS, no query,
// fragment or userinfo) to the lab relay and gateway configuration.
func ValidateV2TrialOrigin(raw string) error {
	_, err := v2TrialOrigin(raw)
	return err
}

// ValidateV2TrialLimits validates relay frame/session bounds.
func ValidateV2TrialLimits(limits V2TrialLimits) error {
	if limits == (V2TrialLimits{}) {
		return defaultV2TrialLimits().validate()
	}
	return limits.validate()
}
