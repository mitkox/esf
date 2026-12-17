package factory

// Asynchronous reviewer trial protocol (KTD11).
//
// Coordinator preparation validates the signed scope, candidate, reviewer
// assignment, trial.md and profile contract; reserves the trial ceiling;
// records a durable trial lease; materializes the digest-bound trial job into
// the verification input mount; and signs a reviewer-bound grant plus a
// short-lived viewer assertion. The verification worker opens the disposable
// guest, installs the candidate, writes the bounded guest manifest and serves
// the session. The lab relay calls the coordinator Check/control RPC and
// accepts only coordinator-signed control frames. The coordinator seals the
// trial receipt only after confirmed cleanup and signed usage settlement.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/mitkox/esf/internal/evidence"
	"github.com/mitkox/esf/internal/sandbox"
)

const (
	V2TrialJobSchema             = "esf/order/trial/job/v2"
	V2TrialJobVersion            = 1
	V2TrialViewerAssertionSchema = "esf/order/trial/viewer-assertion/v2"
	V2TrialWorkerOutputSchema    = "esf/order/trial/output/v2"
	V2TrialGatewayActionVersion  = "esf/order/gateway/trial-action/v2"
	v2TrialGatewayActionDomain   = "esf.order.gateway.trial.v2\x00"
	v2TrialViewerDomain          = "esf/order/trial/viewer-assertion/v2\x00"
	v2TrialJobMaxBytes           = 4 << 20
	v2TrialOutputMaxBytes        = 16 << 20
	v2TrialGatewayActionWindow   = 5 * time.Minute

	V2TrialPurposeBegin = "trial-begin"
	V2TrialPurposeEnd   = "trial-end"

	V2TrialRPCSchema      = "esf/order/trial/rpc/v2"
	V2TrialRPCOpBegin     = "begin"
	V2TrialRPCOpEnd       = "end"
	V2TrialRPCOpCheck     = "check"
	V2TrialRPCOpAttach    = "attach"
	V2TrialRPCOpStatus    = "status"
	V2TrialRPCOpRelay     = "relay-control"
	v2TrialRPCFrameMax    = 1 << 20
	v2TrialRPCConnTimeout = 10 * time.Second
	v2TrialActionAttach   = "trial_attach"
	v2TrialActionEnd      = "trial_end"
)

// V2TrialViewerAssertion is the coordinator-signed short-lived assertion the
// gateway viewer binds to its authenticated browser session. It names the
// exact reviewer, project, role, grant session, assignment, candidate and
// evidence digests.
type V2TrialViewerAssertion struct {
	Schema             string    `json:"schema"`
	Project            string    `json:"project"`
	Order              string    `json:"order"`
	Session            string    `json:"session"`
	Assignment         string    `json:"assignment"`
	Reviewer           string    `json:"reviewer"`
	Role               string    `json:"role"`
	CandidateDigest    string    `json:"candidate_digest"`
	Generation         uint64    `json:"generation"`
	PackageDigest      string    `json:"package_digest"`
	InstructionsDigest string    `json:"instructions_digest"`
	EvidenceDigest     string    `json:"evidence_digest"`
	Relay              string    `json:"relay"`
	Origin             string    `json:"origin"`
	IssuedAt           time.Time `json:"issued_at"`
	ExpiresAt          time.Time `json:"expires_at"`
	Signature          []byte    `json:"signature,omitempty"`
}

func (a V2TrialViewerAssertion) payload() ([]byte, error) {
	a.Signature = nil
	return json.Marshal(a)
}

func (a V2TrialViewerAssertion) validate() error {
	if a.Schema != V2TrialViewerAssertionSchema || !orderName.MatchString(a.Project) || !orderName.MatchString(a.Order) ||
		!orderName.MatchString(a.Session) || !orderName.MatchString(a.Assignment) ||
		strings.TrimSpace(a.Reviewer) == "" || len(a.Reviewer) > 200 || strings.TrimSpace(a.Role) == "" || len(a.Role) > 100 {
		return errors.New("invalid V2 trial viewer assertion identity")
	}
	for _, digest := range []string{a.CandidateDigest, a.PackageDigest, a.InstructionsDigest, a.EvidenceDigest} {
		if !evidenceDigestShapePattern.MatchString(digest) {
			return errors.New("invalid V2 trial viewer assertion digest")
		}
	}
	relay, err := v2TrialRelayAddress(a.Relay)
	if err != nil || relay != a.Relay {
		return errors.New("invalid V2 trial viewer assertion relay")
	}
	origin, err := v2TrialOrigin(a.Origin)
	if err != nil || origin != a.Origin {
		return errors.New("invalid V2 trial viewer assertion origin")
	}
	if a.IssuedAt.IsZero() || a.ExpiresAt.IsZero() || !a.ExpiresAt.After(a.IssuedAt) ||
		a.ExpiresAt.Sub(a.IssuedAt) > v2TrialMaxLifetime {
		return errors.New("invalid V2 trial viewer assertion lifetime")
	}
	return nil
}

// SignV2TrialViewerAssertion signs the canonical viewer assertion bytes with
// the coordinator signing key.
func SignV2TrialViewerAssertion(a *V2TrialViewerAssertion, key ed25519.PrivateKey) error {
	if a == nil || len(key) != ed25519.PrivateKeySize {
		return errors.New("V2 trial viewer assertion requires the coordinator signing key")
	}
	if err := a.validate(); err != nil {
		return err
	}
	raw, err := a.payload()
	if err != nil {
		return err
	}
	a.Signature = ed25519.Sign(key, append([]byte(v2TrialViewerDomain), raw...))
	return nil
}

// VerifyV2TrialViewerAssertion verifies the signature, reviewer/assignment
// binding and current validity against the pinned coordinator public key.
func VerifyV2TrialViewerAssertion(a V2TrialViewerAssertion, key ed25519.PublicKey, now time.Time) error {
	if err := a.validate(); err != nil {
		return err
	}
	if len(key) != ed25519.PublicKeySize || len(a.Signature) != ed25519.SignatureSize {
		return errors.New("unauthenticated V2 trial viewer assertion")
	}
	raw, err := a.payload()
	if err != nil {
		return err
	}
	if !ed25519.Verify(key, append([]byte(v2TrialViewerDomain), raw...), a.Signature) {
		return errors.New("unauthenticated V2 trial viewer assertion")
	}
	if now.Add(v2TrialClockSkew).Before(a.IssuedAt) {
		return errors.New("V2 trial viewer assertion is not yet valid")
	}
	if !now.Before(a.ExpiresAt) {
		return errors.New("V2 trial viewer assertion has expired")
	}
	return nil
}

// V2TrialGatewayAction is a gateway-signed reviewer trial begin or end
// operation. The coordinator derives the reviewer identity from the signed
// local principal and rechecks the live assignment and role.
type V2TrialGatewayAction struct {
	Version         string    `json:"version"`
	Purpose         string    `json:"purpose"`
	Project         string    `json:"project"`
	TenantID        string    `json:"tenant_id,omitempty"`
	Person          string    `json:"person"`
	TeamsUserID     string    `json:"teams_user_id,omitempty"`
	Role            string    `json:"role,omitempty"`
	Order           string    `json:"order"`
	Assignment      string    `json:"assignment,omitempty"`
	CandidateDigest string    `json:"candidate_digest,omitempty"`
	Session         string    `json:"session,omitempty"`
	RequestID       string    `json:"request_id"`
	IssuedAt        time.Time `json:"issued_at"`
	ExpiresAt       time.Time `json:"expires_at"`
	Signature       []byte    `json:"signature,omitempty"`
}

func (a V2TrialGatewayAction) payload() ([]byte, error) {
	a.Signature = nil
	return json.Marshal(a)
}

func (a V2TrialGatewayAction) validate() error {
	if a.Version != V2TrialGatewayActionVersion || (a.Purpose != V2TrialPurposeBegin && a.Purpose != V2TrialPurposeEnd) ||
		!orderName.MatchString(a.Project) || !orderName.MatchString(a.Order) || strings.TrimSpace(a.Person) == "" ||
		len(a.Person) > 200 || strings.TrimSpace(a.RequestID) == "" || len(a.RequestID) > 256 ||
		strings.ContainsAny(a.RequestID, "\x00\r\n") {
		return errors.New("invalid V2 trial gateway action")
	}
	if a.Purpose == V2TrialPurposeBegin {
		if !orderName.MatchString(a.Assignment) || a.Session != "" {
			return errors.New("invalid V2 trial begin action")
		}
		if a.CandidateDigest != "" && !evidenceDigestShapePattern.MatchString(a.CandidateDigest) {
			return errors.New("invalid V2 trial candidate digest")
		}
	} else if !orderName.MatchString(a.Session) || a.Assignment != "" || a.CandidateDigest != "" {
		return errors.New("invalid V2 trial end action")
	}
	return nil
}

// SignV2TrialGatewayAction seals one trial operation with the gateway decision
// key. The private key never enters ESF or the CLI.
func SignV2TrialGatewayAction(a *V2TrialGatewayAction, key ed25519.PrivateKey) error {
	if a == nil || len(key) != ed25519.PrivateKeySize {
		return errors.New("V2 trial gateway action requires a gateway key")
	}
	if err := a.validate(); err != nil {
		return err
	}
	raw, err := a.payload()
	if err != nil {
		return err
	}
	a.Signature = ed25519.Sign(key, append([]byte(v2TrialGatewayActionDomain), raw...))
	return nil
}

// VerifyV2TrialGatewayAction authenticates one gateway-signed trial operation.
func VerifyV2TrialGatewayAction(a V2TrialGatewayAction, key ed25519.PublicKey, project string, now time.Time, replayWindow time.Duration) error {
	if err := a.validate(); err != nil {
		return err
	}
	if project != "" && a.Project != project {
		return errors.New("V2 trial gateway action names another project")
	}
	if len(key) != ed25519.PublicKeySize || len(a.Signature) != ed25519.SignatureSize {
		return errors.New("unauthenticated V2 trial gateway action")
	}
	raw, err := a.payload()
	if err != nil {
		return err
	}
	if !ed25519.Verify(key, append([]byte(v2TrialGatewayActionDomain), raw...), a.Signature) {
		return errors.New("unauthenticated V2 trial gateway action")
	}
	if a.IssuedAt.IsZero() || a.ExpiresAt.IsZero() || !a.ExpiresAt.After(a.IssuedAt) ||
		a.ExpiresAt.Sub(a.IssuedAt) > v2TrialMaxLifetime {
		return errors.New("invalid V2 trial gateway action lifetime")
	}
	if now.Add(v2TrialClockSkew).Before(a.IssuedAt) {
		return errors.New("V2 trial gateway action is not yet valid")
	}
	if now.After(a.ExpiresAt) {
		return errors.New("V2 trial gateway action has expired")
	}
	if replayWindow > 0 && now.Sub(a.IssuedAt) > replayWindow {
		return errors.New("V2 trial gateway action is stale")
	}
	return nil
}

func v2TrialGatewayEventID(action V2TrialGatewayAction, prefix string) string {
	sum := sha256.Sum256([]byte("esf/order/trial/gateway-event/v2\x00" + prefix + "\x00" +
		action.Project + "\x00" + action.Person + "\x00" + action.Order + "\x00" + action.Assignment + "\x00" +
		action.Session + "\x00" + action.CandidateDigest + "\x00" + action.RequestID))
	return prefix + "-" + hex.EncodeToString(sum[:12])
}

// V2TrialJob is the digest-bound coordinator input projection for one trial
// session. It lives only in the read-only verification input mount; Temporal
// carries only its opaque digest.
type V2TrialJob struct {
	Schema             string           `json:"schema"`
	Version            int              `json:"version"`
	JobID              string           `json:"job_id"`
	Order              string           `json:"order"`
	Session            string           `json:"session"`
	Assignment         string           `json:"assignment"`
	Reviewer           string           `json:"reviewer"`
	Role               string           `json:"role"`
	Effect             string           `json:"effect"`
	Account            string           `json:"account"`
	ReserveMicros      int64            `json:"reserve_micros"`
	CandidateDigest    string           `json:"candidate_digest"`
	ScopeDigest        string           `json:"scope_digest"`
	Generation         uint64           `json:"generation"`
	Revision           uint64           `json:"revision"`
	PackageDigest      string           `json:"package_digest"`
	InstructionsDigest string           `json:"instructions_digest"`
	EvidenceDigest     string           `json:"evidence_digest"`
	Relay              string           `json:"relay"`
	RelayTLS           bool             `json:"relay_tls"`
	Origin             string           `json:"origin"`
	Fixture            string           `json:"fixture"`
	Fixtures           []string         `json:"fixtures"`
	AllowedInputs      []string         `json:"allowed_inputs"`
	IdleSeconds        int              `json:"idle_seconds"`
	Limits             V2TrialLimits    `json:"limits"`
	IssuedAt           time.Time        `json:"issued_at"`
	ExpiresAt          time.Time        `json:"expires_at"`
	AbsoluteDeadline   time.Time        `json:"absolute_deadline"`
	Pins               V2TrialGuestPins `json:"pins"`
	Meter              V2TrialMeter     `json:"meter"`
	Ticket             string           `json:"ticket"`
	IdentityDigest     string           `json:"identity_digest,omitempty"`
	IdentityExpiresAt  time.Time        `json:"identity_expires_at,omitzero"`
	InputDigest        string           `json:"input_digest"`
}

// V2TrialMeter is the coordinator-pinned observer metering configuration the
// journal-free verification worker needs for the trial session. It carries
// the observer public key and model binding, never an observer private key.
type V2TrialMeter struct {
	ObserverKey    []byte `json:"observer_key"`
	PolicyDigest   string `json:"policy_digest"`
	Model          string `json:"model"`
	TimeoutSeconds int    `json:"timeout_seconds"`
}

func (m V2TrialMeter) validate() error {
	if len(m.ObserverKey) != ed25519.PublicKeySize || !evidenceDigestShapePattern.MatchString(m.PolicyDigest) ||
		strings.TrimSpace(m.Model) == "" || len(m.Model) > 256 || m.TimeoutSeconds < 1 || m.TimeoutSeconds > 7200 {
		return errors.New("invalid V2 trial meter configuration")
	}
	return nil
}

func (j V2TrialJob) inputPayload() ([]byte, error) {
	copy := j
	copy.Ticket = ""
	copy.InputDigest = ""
	return json.Marshal(copy)
}

func (j V2TrialJob) computeInputDigest() (string, error) {
	raw, err := j.inputPayload()
	if err != nil {
		return "", err
	}
	return digestOfBytes(raw), nil
}

func (j V2TrialJob) validate() error {
	if j.Schema != V2TrialJobSchema || j.Version != V2TrialJobVersion || !orderName.MatchString(j.JobID) ||
		!orderName.MatchString(j.Order) || !orderName.MatchString(j.Session) || !orderName.MatchString(j.Assignment) ||
		strings.TrimSpace(j.Reviewer) == "" || strings.TrimSpace(j.Role) == "" || j.Generation == 0 ||
		!v2EffectIDShape.MatchString(j.Effect) || !v2ValidAccount(j.Account) || j.ReserveMicros < 1 {
		return errors.New("invalid V2 trial job identity")
	}
	for _, digest := range []string{j.CandidateDigest, j.ScopeDigest, j.PackageDigest, j.InstructionsDigest, j.EvidenceDigest} {
		if !evidenceDigestShapePattern.MatchString(digest) {
			return errors.New("invalid V2 trial job digest")
		}
	}
	relay, err := v2TrialRelayAddress(j.Relay)
	if err != nil || relay != j.Relay {
		return errors.New("invalid V2 trial job relay")
	}
	origin, err := v2TrialOrigin(j.Origin)
	if err != nil || origin != j.Origin {
		return errors.New("invalid V2 trial job origin")
	}
	if v2TrialRef(j.Fixture) != nil || !slices.Contains(j.Fixtures, j.Fixture) {
		return errors.New("invalid V2 trial job fixture")
	}
	if len(j.Fixtures) == 0 || len(j.Fixtures) > v2TrialMaxFixtures || len(j.AllowedInputs) == 0 || len(j.AllowedInputs) > v2TrialMaxInputs {
		return errors.New("invalid V2 trial job bounds")
	}
	for _, input := range j.AllowedInputs {
		if !evidenceDigestShapePattern.MatchString(input) {
			return errors.New("invalid V2 trial job input")
		}
	}
	if j.IdleSeconds < 1 || j.IdleSeconds > v2TrialMaxIdleSeconds {
		return errors.New("invalid V2 trial job idle limit")
	}
	if err := j.Limits.validate(); err != nil {
		return err
	}
	if j.IssuedAt.IsZero() || j.ExpiresAt.IsZero() || j.AbsoluteDeadline.IsZero() ||
		!j.ExpiresAt.After(j.IssuedAt) || j.AbsoluteDeadline.Before(j.ExpiresAt) ||
		j.ExpiresAt.Sub(j.IssuedAt) > v2TrialMaxLifetime || j.AbsoluteDeadline.Sub(j.IssuedAt) > v2TrialMaxAbsolute {
		return errors.New("invalid V2 trial job lifetime")
	}
	if err := j.Pins.validate(); err != nil {
		return err
	}
	if j.Pins.IdentityDigest == "" {
		if j.IdentityDigest != "" || !j.IdentityExpiresAt.IsZero() {
			return errors.New("V2 trial job carries an unpinned trial identity")
		}
	} else {
		if j.IdentityDigest != j.Pins.IdentityDigest || !evidenceDigestShapePattern.MatchString(j.IdentityDigest) ||
			j.IdentityExpiresAt.IsZero() || !j.IdentityExpiresAt.After(j.IssuedAt) || j.IdentityExpiresAt.After(j.ExpiresAt) {
			return errors.New("V2 trial job trial identity is missing, tampered or outside the trial window")
		}
	}
	if err := j.Meter.validate(); err != nil {
		return err
	}
	if j.Ticket == "" || len(j.Ticket) > 512 || strings.TrimSpace(j.Ticket) != j.Ticket {
		return errors.New("invalid V2 trial job ticket")
	}
	want, err := j.computeInputDigest()
	if err != nil || want != j.InputDigest {
		return errors.New("invalid V2 trial job input digest")
	}
	return nil
}

// V2TrialBeginRequest is the coordinator's preparation request.
type V2TrialBeginRequest struct {
	OrderID         string
	EventID         string
	Principal       string
	Assignment      string
	CandidateDigest string
	// Optional seals for library/test callers. Production resolves the current
	// signed scope and candidate seals from the journal.
	ScopeSeal     evidence.OrderSeal
	CandidateSeal evidence.OrderSeal
}

// V2TrialBeginResult is the reviewer-bound session material returned through
// the gateway. The viewer URL is built by the gateway; the CLI never sees the
// coordinator journal key.
type V2TrialBeginResult struct {
	Schema             string                 `json:"schema"`
	Project            string                 `json:"project"`
	Order              string                 `json:"order"`
	Session            string                 `json:"session"`
	Assignment         string                 `json:"assignment"`
	Reviewer           string                 `json:"reviewer"`
	Role               string                 `json:"role"`
	CandidateDigest    string                 `json:"candidate_digest"`
	Generation         uint64                 `json:"generation"`
	PackageDigest      string                 `json:"package_digest"`
	InstructionsDigest string                 `json:"instructions_digest"`
	EvidenceDigest     string                 `json:"evidence_digest"`
	Relay              string                 `json:"relay"`
	Origin             string                 `json:"origin"`
	JobID              string                 `json:"job_id"`
	ManifestDigest     string                 `json:"manifest_digest"`
	Grant              V2TrialGrant           `json:"grant"`
	ViewerAssertion    V2TrialViewerAssertion `json:"viewer_assertion"`
	IssuedAt           time.Time              `json:"issued_at"`
	ExpiresAt          time.Time              `json:"expires_at"`
	AbsoluteDeadline   time.Time              `json:"absolute_deadline"`
}

// V2TrialWorkerOutput is the digest-bound result the verification worker
// writes into output staging. The coordinator imports and verifies it; it is
// never a journal authority.
type V2TrialWorkerOutput struct {
	Schema             string                `json:"schema"`
	JobID              string                `json:"job_id"`
	Order              string                `json:"order"`
	Session            string                `json:"session"`
	Assignment         string                `json:"assignment"`
	Reviewer           string                `json:"reviewer"`
	Role               string                `json:"role"`
	CandidateDigest    string                `json:"candidate_digest"`
	ScopeDigest        string                `json:"scope_digest"`
	Generation         uint64                `json:"generation"`
	Revision           uint64                `json:"revision"`
	PackageDigest      string                `json:"package_digest"`
	InstructionsDigest string                `json:"instructions_digest"`
	EvidenceDigest     string                `json:"evidence_digest"`
	Relay              string                `json:"relay"`
	Origin             string                `json:"origin"`
	Fixture            string                `json:"fixture"`
	Guest              string                `json:"guest"`
	Inputs             []string              `json:"inputs,omitempty"`
	Access             V2TrialAccessRecord   `json:"access"`
	Teardown           V2TrialTeardownRecord `json:"teardown"`
	Usage              OrderUsage            `json:"usage"`
	CleanupConfirmed   bool                  `json:"cleanup_confirmed"`
	Uncertainty        string                `json:"uncertainty,omitempty"`
	ObservedAt         time.Time             `json:"observed_at"`
}

func (o V2TrialWorkerOutput) validate() error {
	if o.Schema != V2TrialWorkerOutputSchema || !orderName.MatchString(o.JobID) || !orderName.MatchString(o.Order) ||
		!orderName.MatchString(o.Session) || !orderName.MatchString(o.Assignment) ||
		strings.TrimSpace(o.Reviewer) == "" || strings.TrimSpace(o.Role) == "" ||
		o.CandidateDigest == "" || o.Guest == "" || o.ObservedAt.IsZero() {
		return errors.New("invalid V2 trial worker output identity")
	}
	for _, digest := range []string{o.CandidateDigest, o.ScopeDigest, o.PackageDigest, o.InstructionsDigest, o.EvidenceDigest} {
		if !evidenceDigestShapePattern.MatchString(digest) {
			return errors.New("invalid V2 trial worker output digest")
		}
	}
	if o.Access.Session != o.Session || o.Access.Principal != o.Reviewer || o.Access.Guest != o.Guest ||
		o.Access.Relay != o.Relay || o.Access.ViewerOrigin != o.Origin || o.Access.Fixture != o.Fixture ||
		o.Access.PackageDigest != o.PackageDigest || o.Access.InstructionsDigest != o.InstructionsDigest ||
		o.Access.EvidenceDigest != o.EvidenceDigest {
		return errors.New("trial worker access record is not bound to the checked session")
	}
	if o.Access.OpenedAt.IsZero() || o.Access.ClosedAt.IsZero() || !o.Access.ClosedAt.After(o.Access.OpenedAt) || o.Access.CloseReason == "" {
		return errors.New("trial worker access record has no complete opening and closure")
	}
	if o.Teardown.Session != o.Session || len(o.Teardown.Guests) == 0 || o.Teardown.AttemptedAt.IsZero() {
		return errors.New("trial worker teardown record is incomplete")
	}
	if o.CleanupConfirmed != o.Teardown.Confirmed {
		return errors.New("trial worker cleanup confirmation disagrees with its teardown record")
	}
	return nil
}

// ── input/output staging helpers ────────────────────────────────────────────

func v2TrialJobID(orderID, session string) string {
	sum := sha256.Sum256([]byte("esf/order/trial/job/v2\x00" + orderID + "\x00" + session))
	return "trial-" + hex.EncodeToString(sum[:12])
}

func v2TrialPlacement(session string) string {
	sum := sha256.Sum256([]byte("esf/order/trial/placement/v2\x00" + session))
	return "placement-" + hex.EncodeToString(sum[:12])
}

func v2TrialRelayHostTLS(relay string) bool {
	host, _, err := net.SplitHostPort(relay)
	if err != nil {
		return true
	}
	return !v2TrialLoopback(host)
}

// v2WriteTrialJob materializes the package, instructions and digest-bound job
// manifest into the read-only verification input mount.
func v2WriteTrialJob(inputDir string, job V2TrialJob, packageBytes, instructions []byte) (string, error) {
	if err := job.validate(); err != nil {
		return "", err
	}
	if len(packageBytes) == 0 || digestOfBytes(packageBytes) != job.PackageDigest ||
		len(instructions) == 0 || digestOfBytes(instructions) != job.InstructionsDigest {
		return "", errors.New("trial job input bytes differ from their digests")
	}
	if err := v2WriteInputBlob(inputDir, job.PackageDigest, packageBytes, 128<<20); err != nil {
		return "", err
	}
	if err := v2WriteInputBlob(inputDir, job.InstructionsDigest, instructions, 4<<20); err != nil {
		return "", err
	}
	raw, err := json.Marshal(job)
	if err != nil {
		return "", err
	}
	if len(raw) > v2TrialJobMaxBytes {
		return "", errors.New("trial job exceeds its input bound")
	}
	digest := digestOfBytes(raw)
	if err := v2WriteInputBlob(inputDir, digest, raw, v2TrialJobMaxBytes); err != nil {
		return "", err
	}
	return digest, nil
}

// v2LoadTrialJob resolves one digest-bound trial job and its candidate bytes
// from the read-only input mount.
func v2LoadTrialJob(inputDir, manifestDigest string) (V2TrialJob, []byte, []byte, error) {
	var job V2TrialJob
	if !orderV2QualifDigest(manifestDigest) {
		return job, nil, nil, errors.New("invalid trial job manifest digest")
	}
	raw, err := v2ReadInputBlob(inputDir, manifestDigest, v2TrialJobMaxBytes)
	if err != nil {
		return job, nil, nil, fmt.Errorf("trial job manifest unavailable: %w", err)
	}
	if err = decodeOrder(raw, &job); err != nil || digestOfBytes(raw) != manifestDigest {
		return job, nil, nil, errors.New("trial job manifest is malformed or tampered")
	}
	if err = job.validate(); err != nil {
		return job, nil, nil, err
	}
	pkg, err := v2ReadInputBlob(inputDir, job.PackageDigest, 128<<20)
	if err != nil || digestOfBytes(pkg) != job.PackageDigest {
		return job, nil, nil, errors.New("trial candidate package bytes are missing or tampered")
	}
	instructions, err := v2ReadInputBlob(inputDir, job.InstructionsDigest, 4<<20)
	if err != nil || digestOfBytes(instructions) != job.InstructionsDigest {
		return job, nil, nil, errors.New("trial instructions bytes are missing or tampered")
	}
	return job, pkg, instructions, nil
}

// v2LoadTrialIdentity resolves and verifies the digest-bound short-lived trial
// identity from the read-only verification input mount. A legacy job with no
// pinned identity returns nil; a missing or tampered blob fails closed.
func v2LoadTrialIdentity(inputDir string, job V2TrialJob) ([]byte, error) {
	if job.Pins.IdentityDigest == "" {
		if job.IdentityDigest != "" || !job.IdentityExpiresAt.IsZero() {
			return nil, errors.New("trial job carries an unpinned trial identity")
		}
		return nil, nil
	}
	if job.IdentityDigest != job.Pins.IdentityDigest || !evidenceDigestShapePattern.MatchString(job.IdentityDigest) {
		return nil, errors.New("trial job identity digest does not match its pinned profile contract")
	}
	raw, err := v2ReadInputBlob(inputDir, job.IdentityDigest, v2TrialIdentityMaxBytes)
	if err != nil {
		return nil, errors.New("trial identity bytes are missing or tampered")
	}
	if digestOfBytes(raw) != job.IdentityDigest {
		return nil, errors.New("trial identity digest mismatch")
	}
	var identity OrderV2ProfileTrialIdentity
	if err = decodeOrder(raw, &identity); err != nil {
		return nil, errors.New("trial identity is malformed")
	}
	if err = identity.validate(); err != nil {
		return nil, fmt.Errorf("trial identity is invalid: %w", err)
	}
	canonical, err := identity.payload()
	if err != nil || !bytes.Equal(canonical, raw) {
		return nil, errors.New("trial identity is not in its canonical signed form")
	}
	return raw, nil
}

// v2LoadTrialEnvironment resolves every pinned environment manifest from the
// read-only verification input mount. Missing, tampered or unpinned bytes fail
// closed before any guest is created.
func v2LoadTrialEnvironment(inputDir string, job V2TrialJob) (map[string][]byte, error) {
	out := map[string][]byte{}
	for _, file := range job.Pins.Environment {
		if !evidenceDigestShapePattern.MatchString(file.Digest) {
			return nil, errors.New("trial environment pin digest is invalid")
		}
		if _, exists := out[file.Digest]; exists {
			return nil, errors.New("trial environment pin repeats its digest")
		}
		raw, err := v2ReadInputBlob(inputDir, file.Digest, OrderV2EnvironmentManifestMaxBytes)
		if err != nil || digestOfBytes(raw) != file.Digest {
			return nil, fmt.Errorf("trial environment manifest %s is missing or tampered", file.Path)
		}
		out[file.Digest] = raw
	}
	return out, nil
}

func v2WriteTrialOutput(outputDir string, output V2TrialWorkerOutput, manifestDigest string) (string, error) {
	if err := output.validate(); err != nil {
		return "", err
	}
	raw, err := json.Marshal(output)
	if err != nil {
		return "", err
	}
	if len(raw) > v2TrialOutputMaxBytes {
		return "", errors.New("trial worker output exceeds its bound")
	}
	return v2WriteOutputResult(outputDir, output.JobID, output.Order, manifestDigest, raw)
}

func v2ReadTrialOutput(outputDir, jobID, order, manifestDigest, resultDigest string) (V2TrialWorkerOutput, error) {
	var output V2TrialWorkerOutput
	raw, err := v2ReadOutputBlob(outputDir, resultDigest, v2TrialOutputMaxBytes)
	if err != nil {
		return output, errors.New("trial worker output is missing or tampered")
	}
	if len(raw) == 0 || len(raw) > v2TrialOutputMaxBytes {
		return output, errors.New("trial worker output exceeds its bound")
	}
	if err = decodeOrder(raw, &output); err != nil {
		return output, errors.New("trial worker output is malformed")
	}
	if output.JobID != jobID || output.Order != order {
		return output, errors.New("trial worker output does not bind the requested job")
	}
	if err = output.validate(); err != nil {
		return output, err
	}
	_ = manifestDigest
	return output, nil
}

// ── coordinator preparation and journal records ─────────────────────────────

func v2TrialGatewayKeyFor(d *V2Desk) (ed25519.PublicKey, error) {
	if d == nil {
		return nil, errors.New("V2 desk is unavailable")
	}
	raw := d.policy.Approvals.DecisionKey
	if len(raw) == 0 {
		raw = d.policy.Approvals.GatewayKey
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, errors.New("V2 trial gateway decision key is not configured")
	}
	return ed25519.PublicKey(slices.Clone(raw)), nil
}

// BeginOrderV2Trial prepares one reviewer-bound trial session: validates the
// signed scope/candidate/trial.md/profile contract and live assignment,
// reserves the trial ceiling, records the durable lease and materializes the
// digest-bound job into the verification input mount.
func (d *V2Desk) BeginOrderV2Trial(ctx context.Context, in V2TrialBeginRequest) (V2TrialBeginResult, error) {
	var out V2TrialBeginResult
	if d == nil || len(d.journal.key) != ed25519.PrivateKeySize {
		return out, fmt.Errorf("%w: trial preparation requires the coordinator signing key", ErrOrderV2Trial)
	}
	if ctx == nil || ctx.Err() != nil {
		return out, fmt.Errorf("%w: trial preparation requires an active context", ErrOrderV2Trial)
	}
	caps, err := d.ActivationCapabilities()
	if err != nil {
		return out, fmt.Errorf("%w: %v", ErrOrderV2Trial, err)
	}
	if err = caps.Require(V2CapabilityTrial); err != nil {
		return out, fmt.Errorf("%w: %v", ErrOrderV2Trial, err)
	}
	if err = v2RequireVerificationCutover(d); err != nil {
		return out, fmt.Errorf("%w: %v", ErrOrderV2Trial, err)
	}
	if !orderName.MatchString(in.OrderID) || !orderName.MatchString(in.EventID) ||
		strings.TrimSpace(in.Principal) == "" || len(in.Principal) > 200 || !orderName.MatchString(in.Assignment) {
		return out, fmt.Errorf("%w: incomplete trial preparation identity", ErrOrderV2Trial)
	}
	pins, instructions, err := d.v2TrialPins()
	if err != nil {
		return out, fmt.Errorf("%w: %v", ErrOrderV2Trial, err)
	}
	relay := strings.TrimSpace(d.cfg.Orders.V2TrialRelay)
	if relay == "" {
		return out, fmt.Errorf("%w: orders.v2_trial_relay is not configured", ErrOrderV2Trial)
	}
	if _, err = v2TrialRelayAddress(relay); err != nil || !slices.Contains(pins.AllowOut, relay) {
		return out, fmt.Errorf("%w: trial relay is not allowlisted by the profile trial contract", ErrOrderV2Trial)
	}
	inputDir := strings.TrimSpace(d.cfg.Orders.V2VerificationInputDir)
	if err = v2VerificationDir("input_dir", inputDir, true); err != nil {
		return out, fmt.Errorf("%w: %v", ErrOrderV2Trial, err)
	}

	order, seq, err := d.Load(in.OrderID)
	if err != nil {
		return out, fmt.Errorf("%w: %v", ErrOrderV2Trial, err)
	}
	if seq == 0 {
		return out, fmt.Errorf("%w: trial order has no committed history", ErrOrderV2Trial)
	}
	switch order.Stage {
	case V2StageVerified, V2StageTrial:
	default:
		return out, fmt.Errorf("%w: trial preparation requires the verified candidate stage, not %s", ErrOrderV2Trial, order.Stage)
	}
	if order.Hold != "" {
		return out, fmt.Errorf("%w: held order refuses a new trial session", ErrOrderV2Trial)
	}

	scopeSeal, candidateSeal := in.ScopeSeal, in.CandidateSeal
	// A trial session always resolves the exact scope seal of the order's
	// current grant; an expired or retired grant never authorizes a launch even
	// when an older scope record is still readable.
	grantScope, grantScopeSeal, _, grantErr := d.OrderV2ScopeForGrant(in.OrderID)
	if grantErr != nil {
		return out, fmt.Errorf("%w: no current scope grant authorizes this trial: %v", ErrOrderV2Trial, grantErr)
	}
	_ = grantScope
	if !scopeSeal.IsZero() && scopeSeal.Digest != grantScopeSeal.Digest {
		return out, fmt.Errorf("%w: requested scope seal is not the current grant's scope", ErrOrderV2Trial)
	}
	scopeSeal = grantScopeSeal
	if candidateSeal.IsZero() {
		_, record, _, recordErr := d.v2PackageCandidate(order)
		if recordErr != nil {
			return out, fmt.Errorf("%w: published candidate evidence is unavailable: %v", ErrOrderV2Trial, recordErr)
		}
		seal, sealErr := d.v2ClosureLoadSeal(record.Seal)
		if sealErr != nil {
			return out, fmt.Errorf("%w: published candidate seal is unavailable: %v", ErrOrderV2Trial, sealErr)
		}
		candidateSeal = seal
	}
	// Reuse the synchronous authority checks for the signed scope, candidate,
	// live assignment, current generation and exact bytes.
	plan, err := d.v2TrialPlanForSession(order, scopeSeal, candidateSeal, in.Assignment, in.Principal, pins, instructions)
	if err != nil {
		return out, err
	}
	if in.CandidateDigest != "" && in.CandidateDigest != candidateSeal.Digest {
		return out, fmt.Errorf("%w: requested candidate is not the current published candidate", ErrOrderV2Trial)
	}
	// The profile trial assignment contract must agree with the signed scope.
	profileAssignment := false
	for _, a := range d.profileAssignments() {
		if a.ID == plan.assignment.ID && a.Reviewer == plan.assignment.Reviewer && a.Role == plan.assignment.Role {
			profileAssignment = true
			break
		}
	}
	if !profileAssignment {
		return out, fmt.Errorf("%w: signed trial assignment is not approved by the profile trial contract", ErrOrderV2Trial)
	}

	// Deterministic session identity: a replayed begin request returns the
	// recorded session and re-signs identical bytes rather than a new guest.
	session := v2TrialSessionID(order.ID, plan.assignment.ID, candidateSeal.Digest, in.EventID)
	effect := v2TrialEffectID(session)
	if existing, state, loadErr := d.loadTrialLease(order.ID, session); loadErr == nil {
		if existing.Assignment != plan.assignment.ID || existing.CandidateDigest != candidateSeal.Digest ||
			existing.Reviewer != plan.assignment.Reviewer {
			return out, fmt.Errorf("%w: trial session identity conflicts with a recorded lease", ErrOrderV2Trial)
		}
		_ = state
		return d.v2TrialBeginResultFromLease(order, existing, plan, pins, instructions, inputDir)
	}
	if existingLease, ok := d.v2TrialActiveLeaseForAssignment(SessionsOf(order), plan.assignment.ID); ok && existingLease.Session != session {
		return out, fmt.Errorf("%w: another trial launch is outstanding for this assignment", ErrOrderV2Trial)
	}

	now := d.Now().UTC()
	issued := now
	window := time.Duration(pins.MaxMinutes) * time.Minute
	lifetime := min(window, v2TrialMaxLifetime)
	if !issued.Add(lifetime).After(now) {
		// Never sign an already stale grant; bind only to the current clock on
		// replay windows that have expired.
		issued = now
	}
	idle := plan.idleSeconds
	if idle < 1 || idle > v2TrialMaxIdleSeconds || time.Duration(idle)*time.Second > window {
		return out, fmt.Errorf("%w: invalid trial idle deadline", ErrOrderV2Trial)
	}
	ticket, digest, err := NewV2TrialTicket()
	if err != nil {
		return out, fmt.Errorf("%w: cannot mint trial channel ticket: %v", ErrOrderV2Trial, err)
	}
	jobID := v2TrialJobID(order.ID, session)
	limits := defaultV2TrialLimits()
	limits.MaxSessions = max(1, pins.Verification.MaxSessions)
	reserveMicros, err := d.v2TrialReservationMicros(order.ID, plan.scope, candidateSeal.Digest, plan.policy)
	if err != nil {
		return out, fmt.Errorf("%w: trial budget reservation refused: %v", ErrOrderV2Trial, err)
	}
	identityBytes, identityDigest, identityTTL, err := d.v2TrialIdentity()
	if err != nil {
		return out, fmt.Errorf("%w: %v", ErrOrderV2Trial, err)
	}
	if identityDigest != pins.IdentityDigest {
		return out, fmt.Errorf("%w: trial identity differs from the pinned profile contract", ErrOrderV2Trial)
	}
	environmentFiles, err := d.v2TrialEnvironment()
	if err != nil {
		return out, fmt.Errorf("%w: %v", ErrOrderV2Trial, err)
	}
	if len(environmentFiles) != len(pins.Environment) {
		return out, fmt.Errorf("%w: trial environment manifests differ from the pinned profile contract", ErrOrderV2Trial)
	}
	for i, file := range environmentFiles {
		pin := pins.Environment[i]
		if file.GuestPath != pin.Path || file.Digest != pin.Digest || digestOfBytes(file.Data) != pin.Digest {
			return out, fmt.Errorf("%w: trial environment manifest differs from the pinned profile contract", ErrOrderV2Trial)
		}
	}
	job := V2TrialJob{
		Schema: V2TrialJobSchema, Version: V2TrialJobVersion, JobID: jobID,
		Order: order.ID, Session: session, Assignment: plan.assignment.ID,
		Reviewer: plan.assignment.Reviewer, Role: plan.assignment.Role,
		Effect: effect, Account: plan.policy.Account, ReserveMicros: reserveMicros,
		CandidateDigest: candidateSeal.Digest, ScopeDigest: scopeSeal.Digest,
		Generation: plan.candidate.Generation, Revision: plan.scope.Revision,
		PackageDigest: plan.candidate.PackageDigest, InstructionsDigest: plan.candidate.TrialInstructions,
		EvidenceDigest: plan.evidenceDigest, Relay: relay, RelayTLS: v2TrialRelayHostTLS(relay),
		Origin: pins.Origin, Fixture: pins.Fixtures[0], Fixtures: slices.Clone(pins.Fixtures),
		AllowedInputs: slices.Clone(pins.AllowedInputs), IdleSeconds: idle, Limits: limits,
		IssuedAt: issued, ExpiresAt: issued.Add(lifetime), AbsoluteDeadline: issued.Add(window),
		Pins: pins, Ticket: ticket,
		Meter: V2TrialMeter{
			ObserverKey: slices.Clone(d.policy.Runtime.ObserverKey), PolicyDigest: d.policy.Runtime.PolicyDigest,
			Model: d.policy.Runtime.Model, TimeoutSeconds: d.policy.Runtime.TimeoutSeconds,
		},
		IdentityDigest: identityDigest,
	}
	if identityDigest != "" {
		job.IdentityExpiresAt = issued.Add(identityTTL)
		if job.IdentityExpiresAt.After(job.ExpiresAt) {
			return out, fmt.Errorf("%w: trial identity lifetime exceeds the trial window", ErrOrderV2Trial)
		}
	}
	if err = job.Meter.validate(); err != nil {
		return out, fmt.Errorf("%w: %v", ErrOrderV2Trial, err)
	}
	job.InputDigest, err = job.computeInputDigest()
	if err != nil {
		return out, fmt.Errorf("%w: %v", ErrOrderV2Trial, err)
	}
	if err = job.validate(); err != nil {
		return out, fmt.Errorf("%w: %v", ErrOrderV2Trial, err)
	}
	// Reserve the bounded trial ceiling before any input materialization or
	// guest work. A refused reservation records no lease and writes no job.
	if _, err = d.Reserve(V2ReserveRequest{
		Order: order.ID, EffectID: effect, Phase: V2PhaseTrial, Lease: session,
		Account: plan.policy.Account, Principal: "coordinator", Micros: reserveMicros, At: now,
	}); err != nil {
		return out, fmt.Errorf("%w: trial budget reservation refused: %v", ErrOrderV2Trial, err)
	}
	if len(identityBytes) > 0 {
		if err = v2WriteInputBlob(inputDir, identityDigest, identityBytes, v2TrialIdentityMaxBytes); err != nil {
			return out, fmt.Errorf("%w: trial identity materialization failed: %v", ErrOrderV2Trial, err)
		}
	}
	for _, file := range environmentFiles {
		if err = v2WriteInputBlob(inputDir, file.Digest, file.Data, OrderV2EnvironmentManifestMaxBytes); err != nil {
			return out, fmt.Errorf("%w: trial environment materialization failed: %v", ErrOrderV2Trial, err)
		}
	}
	manifestDigest, err := v2WriteTrialJob(inputDir, job, plan.packageBytes, instructions)
	if err != nil {
		return out, fmt.Errorf("%w: trial job materialization failed: %v", ErrOrderV2Trial, err)
	}
	grant := V2TrialGrant{
		Version: V2TrialSchema, Project: d.policy.Project, Order: order.ID, Session: session,
		Assignment: plan.assignment.ID, Generation: plan.candidate.Generation,
		Principal: plan.assignment.Reviewer, Role: V2TrialRole,
		PackageDigest: plan.candidate.PackageDigest, InstructionsDigest: plan.candidate.TrialInstructions,
		EvidenceDigest: plan.evidenceDigest, Guests: []string{v2TrialPlacement(session)},
		Fixtures: []string{pins.Fixtures[0]}, Relay: relay, Origin: pins.Origin,
		IssuedAt: issued, ExpiresAt: issued.Add(lifetime), AbsoluteDeadline: issued.Add(window),
		IdleSeconds: idle, TicketDigest: digest,
	}
	if err = SignV2TrialGrant(&grant, d.journal.key); err != nil {
		return out, fmt.Errorf("%w: cannot sign trial grant: %v", ErrOrderV2Trial, err)
	}
	assertion := V2TrialViewerAssertion{
		Schema: V2TrialViewerAssertionSchema, Project: d.policy.Project, Order: order.ID, Session: session,
		Assignment: plan.assignment.ID, Reviewer: plan.assignment.Reviewer, Role: plan.assignment.Role,
		CandidateDigest: candidateSeal.Digest, Generation: plan.candidate.Generation,
		PackageDigest: plan.candidate.PackageDigest, InstructionsDigest: plan.candidate.TrialInstructions,
		EvidenceDigest: plan.evidenceDigest, Relay: relay, Origin: pins.Origin,
		IssuedAt: issued, ExpiresAt: issued.Add(min(lifetime, 15*time.Minute)),
	}
	if err = SignV2TrialViewerAssertion(&assertion, d.journal.key); err != nil {
		return out, fmt.Errorf("%w: cannot sign viewer assertion: %v", ErrOrderV2Trial, err)
	}
	plan.session, plan.effect, plan.relay = session, effect, relay
	plan.jobID, plan.manifestDigest, plan.inputDigest = jobID, manifestDigest, job.InputDigest
	plan.packageDigest, plan.ticketDigest, plan.idleSeconds = plan.candidate.PackageDigest, digest, idle
	leaseEvent, err := NewV2Event(v2TrialActionLaunch, in.Principal, d.policy.Project, issued, struct {
		Session         string   `json:"session"`
		Assignment      string   `json:"assignment"`
		CandidateDigest string   `json:"candidate_digest"`
		Generation      uint64   `json:"generation"`
		Instruction     string   `json:"instructions_digest"`
		Inputs          []string `json:"allowed_inputs"`
		JobID           string   `json:"job_id"`
		ManifestDigest  string   `json:"manifest_digest"`
	}{session, plan.assignment.ID, candidateSeal.Digest, plan.candidate.Generation, plan.candidate.TrialInstructions, plan.allowed, jobID, manifestDigest})
	if err != nil {
		return out, fmt.Errorf("%w: %v", ErrOrderV2Trial, err)
	}
	if err = leaseEvent.WithEventID(v2TrialDerivedEventID("tlease", session)); err != nil {
		return out, fmt.Errorf("%w: %v", ErrOrderV2Trial, err)
	}
	plan.event = leaseEvent
	if _, err = d.recordOrderV2TrialLease(plan); err != nil {
		return out, err
	}
	lease, err := d.loadTrialLeaseRequired(order.ID, session)
	if err != nil {
		return out, err
	}
	_ = lease
	return d.v2TrialBeginResultFromPlan(order, plan, session, job, manifestDigest, grant, assertion), nil
}

func (d *V2Desk) profileAssignments() []evidence.OrderV2TrialAssignment {
	if d == nil || d.profile == nil {
		return nil
	}
	return d.profile.Trial.Assignments
}

func SessionsOf(order V2Order) V2TrialState {
	state, err := order.trialState()
	if err != nil {
		return V2TrialState{Schema: v2TrialStateSchema, Sessions: map[string]V2TrialLease{}}
	}
	return state
}

func (d *V2Desk) loadTrialLease(orderID, session string) (V2TrialLease, V2TrialState, error) {
	order, _, err := d.Load(orderID)
	if err != nil {
		return V2TrialLease{}, V2TrialState{}, err
	}
	state, err := order.trialState()
	if err != nil {
		return V2TrialLease{}, V2TrialState{}, err
	}
	lease, ok := state.Sessions[session]
	if !ok {
		return V2TrialLease{}, state, os.ErrNotExist
	}
	return lease, state, nil
}

func (d *V2Desk) loadTrialLeaseRequired(orderID, session string) (V2TrialLease, error) {
	lease, _, err := d.loadTrialLease(orderID, session)
	if err != nil {
		return V2TrialLease{}, fmt.Errorf("%w: trial lease is unavailable: %v", ErrOrderV2Trial, err)
	}
	return lease, nil
}

func (d *V2Desk) v2TrialActiveLeaseForAssignment(state V2TrialState, assignment string) (V2TrialLease, bool) {
	for _, lease := range state.Sessions {
		if lease.Assignment == assignment && lease.State == V2TrialArtifactReady && !lease.Retired && lease.EndRequestedAt.IsZero() {
			return lease, true
		}
	}
	return V2TrialLease{}, false
}

// v2TrialPlanForSession validates the signed scope, candidate, live reviewer
// assignment, exact trial.md and current generation before any external
// effect. It is shared by the synchronous library helper and async begin.
func (d *V2Desk) v2TrialPlanForSession(order V2Order, scopeSeal, candidateSeal evidence.OrderSeal, assignmentID, principal string, pins V2TrialGuestPins, instructions []byte) (*orderV2TrialPlan, error) {
	if len(d.journal.key) != ed25519.PrivateKeySize || len(d.journal.pub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%w: trial preparation requires the coordinator signing key", ErrOrderV2Trial)
	}
	keys := []ed25519.PublicKey{d.journal.pub}
	var scope evidence.OrderV2Scope
	if err := evidence.VerifyOrderSeal(scopeSeal, evidence.OrderKindScopeV2, keys, &scope); err != nil {
		return nil, fmt.Errorf("%w: authorized trial scope does not verify: %v", ErrOrderV2Trial, err)
	}
	var candidate evidence.OrderV2Candidate
	if err := evidence.VerifyOrderSeal(candidateSeal, evidence.OrderKindCandidateV2, keys, &candidate); err != nil {
		return nil, fmt.Errorf("%w: sealed candidate does not verify: %v", ErrOrderV2Trial, err)
	}
	if scope.OrderID != order.ID || scope.Revision == 0 {
		return nil, fmt.Errorf("%w: authorized scope does not identify this order", ErrOrderV2Trial)
	}
	if scope.Limits.TrialMinutes < 1 || scope.Limits.TrialMinutes > v2TrialMaxMinutes {
		return nil, fmt.Errorf("%w: the scope does not authorize a bounded trial window", ErrOrderV2Trial)
	}
	if !slices.Contains(scope.Files, evidence.OrderV2TrialInstructionsFile) || !slices.Contains(scope.Files, "package.bin") {
		return nil, fmt.Errorf("%w: the scope does not require the trial instructions and package", ErrOrderV2Trial)
	}
	assignment, ok := orderV2TrialAssignment(scope, assignmentID)
	if !ok {
		return nil, fmt.Errorf("%w: reviewer assignment %q is missing", ErrOrderV2Trial, assignmentID)
	}
	if _, err := d.trialReviewer(assignment); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrOrderV2Trial, err)
	}
	if principal != "" && principal != assignment.Reviewer {
		return nil, fmt.Errorf("%w: the authenticated principal is not the assigned reviewer", ErrOrderV2Trial)
	}
	if candidate.OrderID != order.ID || candidate.Revision != scope.Revision || candidate.ScopeDigest != scopeSeal.Digest {
		return nil, fmt.Errorf("%w: sealed candidate does not bind the authorized scope", ErrOrderV2Trial)
	}
	if candidate.Generation < scope.Generation || candidate.Generation != order.Generation || candidate.Challenge == "" {
		return nil, fmt.Errorf("%w: sealed candidate does not identify the current generation", ErrOrderV2Trial)
	}
	current, ok, err := order.CurrentCandidate()
	if err != nil || !ok || current.Digest != candidateSeal.Digest || current.Generation != candidate.Generation {
		return nil, fmt.Errorf("%w: the reviewed package is not the current candidate", ErrOrderV2Trial)
	}
	if !evidenceDigestShapePattern.MatchString(candidate.TrialInstructions) ||
		candidate.Manifest[evidence.OrderV2TrialInstructionsFile] != candidate.TrialInstructions {
		return nil, fmt.Errorf("%w: the candidate does not bind its trial instructions", ErrOrderV2Trial)
	}
	if len(instructions) == 0 || digestOfBytes(instructions) != candidate.TrialInstructions {
		return nil, fmt.Errorf("%w: trial instructions differ from the sealed candidate", ErrOrderV2Trial)
	}
	if scope.TrialInstructionsDigest != "" && scope.TrialInstructionsDigest != candidate.TrialInstructions {
		return nil, fmt.Errorf("%w: scope and candidate disagree on the trial instructions digest", ErrOrderV2Trial)
	}
	if !evidenceDigestShapePattern.MatchString(candidate.PackageDigest) || candidate.Manifest["package.bin"] != candidate.PackageDigest {
		return nil, fmt.Errorf("%w: the candidate does not bind its package bytes", ErrOrderV2Trial)
	}
	packageBytes, err := d.Blob(candidate.PackageDigest)
	if err != nil || digestOfBytes(packageBytes) != candidate.PackageDigest {
		return nil, fmt.Errorf("%w: candidate package bytes are missing or substituted", ErrOrderV2Trial)
	}
	if err = pins.validate(); err != nil {
		return nil, fmt.Errorf("%w: invalid trial guest contract: %v", ErrOrderV2Trial, err)
	}
	allowed, err := v2TrialInputs(pins.AllowedInputs, candidate)
	if err != nil {
		return nil, err
	}
	fixtures, err := v2TrialRefs(pins.Fixtures, v2TrialMaxFixtures, "fixture")
	if err != nil {
		return nil, err
	}
	if origin, err := v2TrialOrigin(pins.Origin); err != nil || origin != pins.Origin {
		return nil, fmt.Errorf("%w: invalid trial viewer origin", ErrOrderV2Trial)
	}
	window := time.Duration(scope.Limits.TrialMinutes) * time.Minute
	if pins.MaxMinutes > 0 && time.Duration(pins.MaxMinutes)*time.Minute < window {
		window = time.Duration(pins.MaxMinutes) * time.Minute
	}
	idle := pins.IdleSeconds
	if idle < 1 || idle > v2TrialMaxIdleSeconds || time.Duration(idle)*time.Second > window {
		return nil, fmt.Errorf("%w: invalid trial idle deadline", ErrOrderV2Trial)
	}
	policy, err := d.BudgetPolicy()
	if err != nil {
		return nil, fmt.Errorf("%w: V2 trial budget is unavailable: %v", ErrOrderV2Trial, err)
	}
	issued := d.Now().UTC()
	return &orderV2TrialPlan{
		order: order, scope: scope, candidate: candidate, scopeSeal: scopeSeal, candidateSeal: candidateSeal,
		assignment: assignment, instructions: slices.Clone(instructions), packageBytes: packageBytes,
		allowed: allowed, fixtures: fixtures, origin: pins.Origin, idleSeconds: idle, window: window,
		lifetime: min(window, v2TrialMaxLifetime), issuedAt: issued, principal: principal, policy: policy,
		evidenceDigest: v2TrialEvidenceDigest(candidate),
	}, nil
}

func (d *V2Desk) v2TrialBeginResultFromLease(order V2Order, lease V2TrialLease, plan *orderV2TrialPlan, pins V2TrialGuestPins, instructions []byte, inputDir string) (V2TrialBeginResult, error) {
	if lease.ManifestDigest == "" || lease.JobID == "" {
		return V2TrialBeginResult{}, fmt.Errorf("%w: recorded trial session has no prepared job", ErrOrderV2Trial)
	}
	job, _, _, err := v2LoadTrialJob(inputDir, lease.ManifestDigest)
	if err != nil {
		return V2TrialBeginResult{}, fmt.Errorf("%w: %v", ErrOrderV2Trial, err)
	}
	if job.Session != lease.Session || job.Assignment != lease.Assignment ||
		job.CandidateDigest != lease.CandidateDigest || job.JobID != lease.JobID {
		return V2TrialBeginResult{}, fmt.Errorf("%w: recorded trial job differs from the lease", ErrOrderV2Trial)
	}
	grant := v2TrialGrantFromLease(d.policy.Project, lease)
	if err := SignV2TrialGrant(&grant, d.journal.key); err != nil {
		return V2TrialBeginResult{}, fmt.Errorf("%w: %v", ErrOrderV2Trial, err)
	}
	assertion := V2TrialViewerAssertion{
		Schema: V2TrialViewerAssertionSchema, Project: d.policy.Project, Order: order.ID, Session: lease.Session,
		Assignment: lease.Assignment, Reviewer: lease.Reviewer, Role: lease.Role,
		CandidateDigest: lease.CandidateDigest, Generation: lease.Generation,
		PackageDigest: lease.PackageDigest, InstructionsDigest: lease.InstructionsDigest,
		EvidenceDigest: lease.EvidenceDigest, Relay: lease.Relay, Origin: lease.Origin,
		IssuedAt: lease.IssuedAt, ExpiresAt: lease.IssuedAt.Add(min(lease.ExpiresAt.Sub(lease.IssuedAt), 15*time.Minute)),
	}
	if err := SignV2TrialViewerAssertion(&assertion, d.journal.key); err != nil {
		return V2TrialBeginResult{}, fmt.Errorf("%w: %v", ErrOrderV2Trial, err)
	}
	return V2TrialBeginResult{
		Schema: V2TrialJobSchema, Project: d.policy.Project, Order: order.ID, Session: lease.Session,
		Assignment: lease.Assignment, Reviewer: lease.Reviewer, Role: lease.Role,
		CandidateDigest: lease.CandidateDigest, Generation: lease.Generation,
		PackageDigest: lease.PackageDigest, InstructionsDigest: lease.InstructionsDigest,
		EvidenceDigest: lease.EvidenceDigest, Relay: lease.Relay, Origin: lease.Origin,
		JobID: lease.JobID, ManifestDigest: lease.ManifestDigest, Grant: grant, ViewerAssertion: assertion,
		IssuedAt: lease.IssuedAt, ExpiresAt: lease.ExpiresAt, AbsoluteDeadline: lease.AbsoluteDeadline,
	}, nil
}

func (d *V2Desk) v2TrialBeginResultFromPlan(order V2Order, plan *orderV2TrialPlan, session string, job V2TrialJob, manifestDigest string, grant V2TrialGrant, assertion V2TrialViewerAssertion) V2TrialBeginResult {
	return V2TrialBeginResult{
		Schema: V2TrialJobSchema, Project: d.policy.Project, Order: order.ID, Session: session,
		Assignment: plan.assignment.ID, Reviewer: plan.assignment.Reviewer, Role: plan.assignment.Role,
		CandidateDigest: plan.candidateSeal.Digest, Generation: plan.candidate.Generation,
		PackageDigest: plan.candidate.PackageDigest, InstructionsDigest: plan.candidate.TrialInstructions,
		EvidenceDigest: plan.evidenceDigest, Relay: plan.relay, Origin: plan.origin,
		JobID: job.JobID, ManifestDigest: manifestDigest, Grant: grant, ViewerAssertion: assertion,
		IssuedAt: job.IssuedAt, ExpiresAt: job.ExpiresAt, AbsoluteDeadline: job.AbsoluteDeadline,
	}
}

func v2TrialGrantFromLease(project string, lease V2TrialLease) V2TrialGrant {
	fixture := ""
	if len(lease.Fixtures) > 0 {
		fixture = lease.Fixtures[0]
	}
	return V2TrialGrant{
		Version: V2TrialSchema, Project: project, Order: lease.Order, Session: lease.Session,
		Assignment: lease.Assignment, Generation: lease.Generation, Principal: lease.Reviewer, Role: V2TrialRole,
		PackageDigest: lease.PackageDigest, InstructionsDigest: lease.InstructionsDigest,
		EvidenceDigest: lease.EvidenceDigest, Guests: []string{v2TrialPlacement(lease.Session)},
		Fixtures: []string{fixture}, Relay: lease.Relay, Origin: lease.Origin,
		IssuedAt: lease.IssuedAt, ExpiresAt: lease.ExpiresAt, AbsoluteDeadline: lease.AbsoluteDeadline,
		IdleSeconds: lease.IdleSeconds, TicketDigest: lease.TicketDigest,
	}
}

// EndOrderV2Trial requests an orderly reviewer session end. The relay Check
// RPC denies further frames immediately and the verification worker stops and
// tears down the guest; the result still yields a normal receipt after
// confirmed cleanup and signed usage. A wrong principal is refused.
func (d *V2Desk) EndOrderV2Trial(ctx context.Context, orderID, session, principal, eventID string) (V2TrialLease, error) {
	var lease V2TrialLease
	if d == nil || len(d.journal.key) != ed25519.PrivateKeySize {
		return lease, fmt.Errorf("%w: trial end requires the coordinator signing key", ErrOrderV2Trial)
	}
	if ctx == nil || ctx.Err() != nil {
		return lease, fmt.Errorf("%w: trial end requires an active context", ErrOrderV2Trial)
	}
	if !orderName.MatchString(orderID) || !orderName.MatchString(session) || !orderName.MatchString(eventID) ||
		strings.TrimSpace(principal) == "" || len(principal) > 200 {
		return lease, fmt.Errorf("%w: incomplete trial end request", ErrOrderV2Trial)
	}
	caps, err := d.ActivationCapabilities()
	if err != nil {
		return lease, fmt.Errorf("%w: %v", ErrOrderV2Trial, err)
	}
	if err = caps.Require(V2CapabilityTrial); err != nil && !errors.Is(err, ErrV2ActivationRefused) {
		return lease, fmt.Errorf("%w: %v", ErrOrderV2Trial, err)
	}
	order, _, err := d.Load(orderID)
	if err != nil {
		return lease, fmt.Errorf("%w: %v", ErrOrderV2Trial, err)
	}
	state, err := order.trialState()
	if err != nil {
		return lease, fmt.Errorf("%w: %v", ErrOrderV2Trial, err)
	}
	lease, ok := state.Sessions[session]
	if !ok || lease.Order != orderID {
		return lease, fmt.Errorf("%w: unknown trial session", ErrOrderV2Trial)
	}
	if lease.Reviewer != principal {
		return lease, fmt.Errorf("%w: only the assigned reviewer may end the trial session", ErrOrderV2Trial)
	}
	if lease.State == V2TrialClosed || !lease.EndRequestedAt.IsZero() {
		return lease, nil
	}
	now := d.Now().UTC()
	ev, err := NewV2Event(v2TrialActionEnd, principal, d.policy.Project, now, struct {
		Session string `json:"session"`
	}{session})
	if err != nil {
		return lease, fmt.Errorf("%w: %v", ErrOrderV2Trial, err)
	}
	if err = ev.WithEventID(v2TrialDerivedEventID("tend", session)); err != nil {
		return lease, fmt.Errorf("%w: %v", ErrOrderV2Trial, err)
	}
	if _, err = d.Update(orderID, ev, func(o *V2Order) (string, error) {
		current, err := o.trialState()
		if err != nil {
			return "", err
		}
		lease, ok := current.Sessions[session]
		if !ok || lease.Order != orderID {
			return "", errors.New("unknown trial session")
		}
		if lease.Reviewer != principal {
			return "", errors.New("only the assigned reviewer may end the trial session")
		}
		if lease.State == V2TrialClosed {
			return "trial-ended", nil
		}
		lease.EndRequestedAt = now
		lease.Updated = now
		current.Sessions[session] = lease
		if err = o.PutUnit(v2TrialUnit, current); err != nil {
			return "", err
		}
		return "trial-ended", nil
	}); err != nil {
		return V2TrialLease{}, fmt.Errorf("%w: cannot record trial end: %v", ErrOrderV2Trial, err)
	}
	return d.loadTrialLeaseRequired(orderID, session)
}

// AttachOrderV2TrialGuest records the disposable guest identity the
// verification worker created for one trial session. The relay's guest check
// then binds the outbound channel to this exact guest.
func (d *V2Desk) AttachOrderV2TrialGuest(ctx context.Context, orderID, session, guest string) (V2TrialLease, error) {
	var lease V2TrialLease
	if d == nil || len(d.journal.key) != ed25519.PrivateKeySize {
		return lease, fmt.Errorf("%w: trial attach requires the coordinator signing key", ErrOrderV2Trial)
	}
	if ctx == nil || ctx.Err() != nil || !orderName.MatchString(orderID) || !orderName.MatchString(session) || v2TrialRef(guest) != nil {
		return lease, fmt.Errorf("%w: incomplete trial guest attach", ErrOrderV2Trial)
	}
	caps, err := d.ActivationCapabilities()
	if err != nil {
		return lease, fmt.Errorf("%w: %v", ErrOrderV2Trial, err)
	}
	if err = caps.Require(V2CapabilityGuestCreation); err != nil {
		// Drain refuses new guest creation but still lets an already-created
		// in-flight trial guest attach to its existing lease for clean teardown.
		if !(errors.Is(err, ErrV2ActivationRefused) && caps.Mode == V2Drain) {
			return lease, fmt.Errorf("%w: %v", ErrOrderV2Trial, err)
		}
	}
	order, _, err := d.Load(orderID)
	if err != nil {
		return lease, fmt.Errorf("%w: %v", ErrOrderV2Trial, err)
	}
	state, err := order.trialState()
	if err != nil {
		return lease, fmt.Errorf("%w: %v", ErrOrderV2Trial, err)
	}
	current, ok := state.Sessions[session]
	if !ok || current.Order != orderID || current.State != V2TrialArtifactReady ||
		current.Retired || !current.EndRequestedAt.IsZero() {
		return lease, fmt.Errorf("%w: trial session is not open for guest attachment", ErrOrderV2Trial)
	}
	if current.Guest != "" {
		if current.Guest != guest {
			return lease, fmt.Errorf("%w: trial session already bound another guest", ErrOrderV2Trial)
		}
		return current, nil
	}
	now := d.Now().UTC()
	ev, err := NewV2Event(v2TrialActionAttach, "coordinator", d.policy.Project, now, struct {
		Session string `json:"session"`
		Guest   string `json:"guest"`
	}{session, guest})
	if err != nil {
		return lease, fmt.Errorf("%w: %v", ErrOrderV2Trial, err)
	}
	if err = ev.WithEventID(v2TrialDerivedEventID("tattach", session)); err != nil {
		return lease, fmt.Errorf("%w: %v", ErrOrderV2Trial, err)
	}
	if _, err = d.Update(orderID, ev, func(o *V2Order) (string, error) {
		current, err := o.trialState()
		if err != nil {
			return "", err
		}
		lease, ok := current.Sessions[session]
		if !ok || lease.Order != orderID {
			return "", errors.New("unknown trial session")
		}
		if lease.State != V2TrialArtifactReady || lease.Retired || !lease.EndRequestedAt.IsZero() {
			return "", errors.New("trial session is not open for guest attachment")
		}
		if lease.Guest != "" {
			if lease.Guest != guest {
				return "", errors.New("trial session already bound another guest")
			}
			return "trial-attached", nil
		}
		lease.Guest = guest
		lease.Updated = now
		current.Sessions[session] = lease
		if err = o.PutUnit(v2TrialUnit, current); err != nil {
			return "", err
		}
		return "trial-attached", nil
	}); err != nil {
		return V2TrialLease{}, fmt.Errorf("%w: cannot record trial guest attachment: %v", ErrOrderV2Trial, err)
	}
	return d.loadTrialLeaseRequired(orderID, session)
}

// CheckOrderV2TrialGrant is the coordinator's relay Check RPC. It revalidates
// the signed grant, active lease, current candidate, live reviewer role and
// guest binding on authorization, attachment, renewal and every forwarded
// frame. Any unavailable journal or stale authority denies.
func (d *V2Desk) CheckOrderV2TrialGrant(ctx context.Context, grant V2TrialGrant, stage, guest string) error {
	if d == nil || len(d.journal.pub) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: trial check requires the trusted coordinator public key", ErrOrderV2Trial)
	}
	if ctx == nil || ctx.Err() != nil {
		return fmt.Errorf("%w: trial check context is unavailable", ErrOrderV2Trial)
	}
	now := d.Now().UTC()
	if err := VerifyV2TrialGrant(grant, d.journal.pub, now); err != nil {
		return fmt.Errorf("%w: %v", ErrOrderV2Trial, err)
	}
	if grant.Project != d.policy.Project {
		return fmt.Errorf("%w: trial grant names another project", ErrOrderV2Trial)
	}
	if relay := strings.TrimSpace(d.cfg.Orders.V2TrialRelay); relay != "" && grant.Relay != relay {
		return fmt.Errorf("%w: trial grant relay is not the configured relay", ErrOrderV2Trial)
	}
	order, _, err := d.Load(grant.Order)
	if err != nil {
		return fmt.Errorf("%w: trial order is unavailable: %v", ErrOrderV2Trial, err)
	}
	state, err := order.trialState()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrOrderV2Trial, err)
	}
	lease, ok := state.Sessions[grant.Session]
	if !ok || lease.Order != grant.Order || lease.Assignment != grant.Assignment && grant.Assignment != "" {
		return fmt.Errorf("%w: trial session is unknown", ErrOrderV2Trial)
	}
	if !lease.EndRequestedAt.IsZero() {
		return fmt.Errorf("%w: trial session was ended by the reviewer", ErrOrderV2Trial)
	}
	if !now.Before(lease.ExpiresAt) || now.After(lease.AbsoluteDeadline) {
		return fmt.Errorf("%w: trial lease has expired", ErrOrderV2Trial)
	}
	return d.checkTrialLeaseAuthority(order, lease, &grant, stage, guest)
}

// checkTrialLeaseAuthority validates that a recorded trial lease still binds
// the live order, candidate, reviewer role, sealed scope and session. It is
// used by every relay check and again before a receipt is sealed, so a
// withdrawn reviewer, replaced candidate or moved order cannot mature a
// session that started under earlier authority.
func (d *V2Desk) checkTrialLeaseAuthority(order V2Order, lease V2TrialLease, grant *V2TrialGrant, stage, guest string) error {
	if v2FlowTerminal(order.Stage) || order.Stage != V2StageTrial && order.Stage != V2StageVerified {
		return fmt.Errorf("%w: trial order is no longer in a trial stage", ErrOrderV2Trial)
	}
	if order.Hold != "" {
		return fmt.Errorf("%w: held trial order denies access", ErrOrderV2Trial)
	}
	if lease.Retired || lease.State != V2TrialArtifactReady {
		return fmt.Errorf("%w: trial session is closed or retired", ErrOrderV2Trial)
	}
	if grant != nil {
		if grant.Principal != lease.Reviewer || grant.PackageDigest != lease.PackageDigest ||
			grant.InstructionsDigest != lease.InstructionsDigest || grant.EvidenceDigest != lease.EvidenceDigest ||
			grant.TicketDigest != lease.TicketDigest || grant.Relay != lease.Relay || grant.Origin != lease.Origin ||
			lease.Generation != 0 && grant.Generation != 0 && grant.Generation != lease.Generation {
			return fmt.Errorf("%w: trial grant does not bind the recorded lease", ErrOrderV2Trial)
		}
	}
	// Candidate replacement/withdrawal retires authority even before a durable
	// retirement event is recorded.
	current, ok, err := order.CurrentCandidate()
	if err != nil || !ok || current.Digest != lease.CandidateDigest || current.Generation != lease.Generation {
		return fmt.Errorf("%w: the trial candidate was replaced", ErrOrderV2Trial)
	}
	assignment := evidence.OrderV2TrialAssignment{ID: lease.Assignment, Reviewer: lease.Reviewer, Role: lease.Role}
	if _, err = d.trialReviewer(assignment); err != nil {
		return fmt.Errorf("%w: %v", ErrOrderV2Trial, err)
	}
	// Every relay Check, attachment, frame and receipt revalidates the exact
	// scope seal of the current grant as well as its expiry and generation.
	_, scopeSeal, _, grantErr := d.OrderV2ScopeForGrant(order.ID)
	if grantErr != nil {
		return fmt.Errorf("%w: the trial grant is no longer current: %v", ErrOrderV2Trial, grantErr)
	}
	if scopeSeal.Digest != lease.ScopeDigest {
		return fmt.Errorf("%w: the trial scope is no longer the authorized scope", ErrOrderV2Trial)
	}
	if stage == "guest" || stage == "attach" && guest != "" {
		if lease.Guest == "" || lease.Guest != guest {
			return fmt.Errorf("%w: guest is not bound to this trial session", ErrOrderV2Trial)
		}
	}
	return nil
}

// V2TrialOutputRecorded is the durable outcome of importing one worker trial
// result.
type V2TrialOutputRecorded struct {
	Lease    V2TrialLease
	Access   *V2TrialAccessRecord
	Teardown *V2TrialTeardownRecord
	Trial    *evidence.OrderV2Trial
	Seal     *evidence.OrderSeal
	Held     bool
}

func (d *V2Desk) recordAsyncTrialFailure(orderID, session, guest, failure, uncertainty string, cleanupConfirmed bool, usage *OrderUsage) error {
	at := d.Now().UTC()
	payload := v2TrialResultPayload{
		Session: session, State: V2TrialLaunchFailed, Guest: guest, LaunchFailure: failure,
		CleanupConfirmed: cleanupConfirmed, CleanupUncertainty: uncertainty, SignedUsage: usage,
	}
	ev, err := NewV2Event("trial_result", "coordinator", d.policy.Project, at, payload)
	if err != nil {
		return err
	}
	if err = ev.WithEventID(v2TrialDerivedEventID("tfail", session)); err != nil {
		return err
	}
	_, err = d.Update(orderID, ev, func(o *V2Order) (string, error) {
		state, err := o.trialState()
		if err != nil {
			return "", err
		}
		lease, ok := state.Sessions[session]
		if !ok {
			return "", errors.New("trial session has no recorded lease")
		}
		if lease.State == V2TrialClosed {
			return "trial-closed", nil
		}
		if lease.State == V2TrialLaunchFailed && lease.LaunchFailure == failure &&
			lease.CleanupConfirmed == cleanupConfirmed && lease.CleanupUncertainty == uncertainty {
			return "trial-failed", nil
		}
		if lease.State == V2TrialLaunchFailed {
			changed := false
			if lease.LaunchFailure != failure {
				lease.LaunchFailure = failure
				changed = true
			}
			if guest != "" && lease.Guest != guest {
				lease.Guest = guest
				changed = true
			}
			if lease.CleanupConfirmed != cleanupConfirmed {
				lease.CleanupConfirmed = cleanupConfirmed
				changed = true
			}
			if lease.CleanupUncertainty != uncertainty {
				lease.CleanupUncertainty = uncertainty
				changed = true
			}
			if usage != nil && lease.SignedUsage == nil {
				copy := *usage
				lease.SignedUsage = &copy
				changed = true
			}
			if !changed {
				return "trial-failed", nil
			}
			lease.Updated = at
			state.Sessions[session] = lease
			return "trial-failed", o.PutUnit(v2TrialUnit, state)
		}
		lease.State = V2TrialLaunchFailed
		lease.LaunchFailure = failure
		if guest != "" {
			lease.Guest = guest
		}
		lease.CleanupConfirmed = cleanupConfirmed
		lease.CleanupUncertainty = uncertainty
		if usage != nil {
			copy := *usage
			lease.SignedUsage = &copy
		}
		lease.Updated = at
		state.Sessions[session] = lease
		if err = o.PutUnit(v2TrialUnit, state); err != nil {
			return "", err
		}
		return "trial-failed", nil
	})
	return err
}

// RecordOrderV2TrialWorkerResult verifies the verification worker's output
// staging result for one session, records access/teardown/usage, seals the
// trial receipt only when cleanup is confirmed and signed usage verifies, and
// settles actual spend with the signed measurement. Teardown-only, missing or
// tampered usage holds the reservation and records no receipt.
func (d *V2Desk) RecordOrderV2TrialWorkerResult(ctx context.Context, orderID, session, jobID, manifestDigest, resultDigest string) (V2TrialOutputRecorded, error) {
	var out V2TrialOutputRecorded
	if d == nil || len(d.journal.key) != ed25519.PrivateKeySize {
		return out, fmt.Errorf("%w: trial record requires the coordinator signing key", ErrOrderV2Trial)
	}
	if ctx == nil || ctx.Err() != nil || !orderName.MatchString(orderID) || !orderName.MatchString(session) ||
		!orderName.MatchString(jobID) || !orderV2QualifDigest(manifestDigest) || !orderV2QualifDigest(resultDigest) {
		return out, fmt.Errorf("%w: invalid trial record request", ErrOrderV2Trial)
	}
	caps, err := d.ActivationCapabilities()
	if err != nil {
		return out, fmt.Errorf("%w: %v", ErrOrderV2Trial, err)
	}
	if err = caps.Require(V2CapabilityTrialRetirement); err != nil {
		return out, fmt.Errorf("%w: %v", ErrOrderV2Trial, err)
	}
	order, _, err := d.Load(orderID)
	if err != nil {
		return out, fmt.Errorf("%w: %v", ErrOrderV2Trial, err)
	}
	state, err := order.trialState()
	if err != nil {
		return out, fmt.Errorf("%w: %v", ErrOrderV2Trial, err)
	}
	lease, ok := state.Sessions[session]
	if !ok || lease.Order != orderID || lease.Assignment == "" {
		return out, fmt.Errorf("%w: trial session is unknown", ErrOrderV2Trial)
	}
	if lease.State == V2TrialClosed {
		// Replay a recorded receipt and retry any unsettled signed usage.
		for _, receipt := range state.Receipts {
			if receipt.Session != session {
				continue
			}
			if receipt.Retired {
				return out, fmt.Errorf("%w: trial receipt was retired", ErrOrderV2Trial)
			}
			trial := receipt.Trial
			seal := receipt.Seal
			access, teardown := receipt.Access, receipt.Teardown
			out = V2TrialOutputRecorded{Lease: lease, Access: &access, Teardown: &teardown, Trial: &trial, Seal: &seal}
			if settleErr := d.retryOrderV2TrialLeaseSettlement(orderID, lease, lease.Guest, &teardown); settleErr != nil {
				return out, fmt.Errorf("%w: cannot retry trial settlement: %v", ErrOrderV2Trial, settleErr)
			}
			return out, nil
		}
		return out, fmt.Errorf("%w: closed trial session has no recorded receipt", ErrOrderV2Trial)
	}
	if lease.State != V2TrialArtifactReady {
		return out, fmt.Errorf("%w: trial session is %s", ErrOrderV2Trial, lease.State)
	}
	if lease.JobID != "" && lease.JobID != jobID || lease.ManifestDigest != "" && lease.ManifestDigest != manifestDigest {
		return out, fmt.Errorf("%w: trial result does not bind the recorded job", ErrOrderV2Trial)
	}
	inputDir := strings.TrimSpace(d.cfg.Orders.V2VerificationInputDir)
	job, _, _, err := v2LoadTrialJob(inputDir, manifestDigest)
	if err != nil {
		return out, fmt.Errorf("%w: %v", ErrOrderV2Trial, err)
	}
	if job.JobID != jobID || job.Order != orderID || job.Session != session ||
		job.Assignment != lease.Assignment || job.Reviewer != lease.Reviewer || job.Role != lease.Role ||
		job.CandidateDigest != lease.CandidateDigest || job.ScopeDigest != lease.ScopeDigest ||
		job.Generation != lease.Generation || job.InstructionsDigest != lease.InstructionsDigest ||
		job.PackageDigest != lease.PackageDigest || job.EvidenceDigest != lease.EvidenceDigest {
		return out, fmt.Errorf("%w: trial job differs from the durable lease", ErrOrderV2Trial)
	}
	outputDir := strings.TrimSpace(d.cfg.Orders.V2VerificationOutputDir)
	if err = v2VerificationDir("output_dir", outputDir, false); err != nil {
		return out, fmt.Errorf("%w: %v", ErrOrderV2Trial, err)
	}
	markerDigest, found, err := v2ReadOutputResultMarker(outputDir, jobID, orderID, manifestDigest)
	if err != nil || !found || markerDigest != resultDigest {
		return out, fmt.Errorf("%w: trial worker result marker is missing or tampered", ErrOrderV2Trial)
	}
	output, err := v2ReadTrialOutput(outputDir, jobID, orderID, manifestDigest, resultDigest)
	if err != nil {
		return out, fmt.Errorf("%w: %v", ErrOrderV2Trial, err)
	}
	if output.Session != lease.Session || output.Assignment != lease.Assignment || output.Reviewer != lease.Reviewer ||
		output.Role != lease.Role || output.CandidateDigest != lease.CandidateDigest ||
		output.ScopeDigest != lease.ScopeDigest || output.Generation != lease.Generation ||
		output.PackageDigest != lease.PackageDigest || output.InstructionsDigest != lease.InstructionsDigest ||
		output.EvidenceDigest != lease.EvidenceDigest || output.Relay != lease.Relay || output.Origin != lease.Origin ||
		output.Fixture != job.Fixture {
		return out, fmt.Errorf("%w: trial worker output does not bind the recorded session", ErrOrderV2Trial)
	}
	if lease.Guest != "" && output.Guest != lease.Guest {
		return out, fmt.Errorf("%w: trial worker output names another guest", ErrOrderV2Trial)
	}
	if err = d.checkTrialLeaseAuthority(order, lease, nil, "", ""); err != nil {
		_ = d.recordAsyncTrialFailure(orderID, session, output.Guest, err.Error(), "trial authority changed during the session", false, nil)
		return out, fmt.Errorf("%w: %v", ErrOrderV2Trial, err)
	}
	plan := &orderV2TrialPlan{
		order: order, scope: evidence.OrderV2Scope{OrderID: orderID, Revision: job.Revision, Generation: job.Generation},
		candidate: evidence.OrderV2Candidate{
			OrderID: orderID, Revision: job.Revision, ScopeDigest: job.ScopeDigest, Generation: job.Generation,
			PackageDigest: job.PackageDigest, TrialInstructions: job.InstructionsDigest, Challenge: "trial",
		},
		candidateSeal: lease.CandidateSeal, scopeSeal: lease.ScopeSeal,
		assignment:     evidence.OrderV2TrialAssignment{ID: lease.Assignment, Reviewer: lease.Reviewer, Role: lease.Role},
		evidenceDigest: lease.EvidenceDigest, allowed: slices.Clone(lease.AllowedInputs),
		fixtures: slices.Clone(lease.Fixtures), origin: lease.Origin, relay: lease.Relay,
		session: lease.Session, effect: lease.Effect, principal: "coordinator",
		issuedAt: lease.IssuedAt, window: lease.AbsoluteDeadline.Sub(lease.IssuedAt),
		lifetime: lease.ExpiresAt.Sub(lease.IssuedAt), jobID: job.JobID, manifestDigest: manifestDigest,
	}
	if lease.CandidateSeal.IsZero() || lease.ScopeSeal.IsZero() {
		return out, fmt.Errorf("%w: trial lease is missing its signed scope/candidate seals", ErrOrderV2Trial)
	}
	if err = plan.validateAccess(output.Access, output.Guest); err != nil {
		_ = d.recordAsyncTrialFailure(orderID, session, output.Guest, "trial access record is unusable", output.Uncertainty, output.CleanupConfirmed, nil)
		return out, fmt.Errorf("%w: %v", ErrOrderV2Trial, err)
	}
	if len(output.Inputs) == 0 {
		output.Inputs = []string{job.AllowedInputs[0]}
	}
	usage, err := plan.usage(output.Access, output.Inputs)
	if err != nil {
		_ = d.recordAsyncTrialFailure(orderID, session, output.Guest, "trial usage is unusable", output.Uncertainty, output.CleanupConfirmed, nil)
		return out, fmt.Errorf("%w: %v", ErrOrderV2Trial, err)
	}
	reservation, err := d.Reservation(orderID, lease.Effect)
	if err != nil {
		return out, fmt.Errorf("%w: trial reservation is unavailable: %v", ErrOrderV2Trial, err)
	}
	if reservation.Phase != V2PhaseTrial {
		return out, fmt.Errorf("%w: trial effect has the wrong phase", ErrOrderV2Trial)
	}
	usageValid := len(output.Usage.Reservation.Signature) != 0 && len(output.Usage.Completion.Signature) != 0
	if usageValid {
		if err = d.policy.Runtime.VerifyUsage(output.Usage, output.Guest, lease.Session, job.Meter.Model, reservation.Micros); err != nil {
			usageValid = false
		}
	}
	if !output.CleanupConfirmed || !output.Teardown.Confirmed {
		uncertainty := output.Uncertainty
		if uncertainty == "" {
			uncertainty = output.Teardown.Uncertainty
		}
		var keepUsage *OrderUsage
		if usageValid {
			copy := output.Usage
			keepUsage = &copy
		}
		_ = d.recordAsyncTrialFailure(orderID, session, output.Guest, "trial cleanup is unconfirmed", uncertainty, false, keepUsage)
		out.Lease, _ = d.loadTrialLeaseRequired(orderID, session)
		out.Access, out.Teardown = &output.Access, &output.Teardown
		return out, errors.Join(fmt.Errorf("%w: trial cleanup is unconfirmed", ErrOrderV2TrialLaunch), fmt.Errorf("%w: %s", ErrOrderV2TrialCleanup, uncertainty))
	}
	if !usageValid {
		_ = d.recordAsyncTrialFailure(orderID, session, output.Guest, "trial signed usage is unusable", "signed usage is missing or tampered", true, nil)
		out.Lease, _ = d.loadTrialLeaseRequired(orderID, session)
		out.Access, out.Teardown = &output.Access, &output.Teardown
		return out, fmt.Errorf("%w: trial signed usage is missing or tampered; ceiling stays held", ErrOrderV2Trial)
	}
	trial := evidence.OrderV2Trial{
		OrderID: orderID, Revision: job.Revision, Generation: lease.Generation,
		CandidateDigest: lease.CandidateDigest, Assignment: lease.Assignment,
		Reviewer: lease.Reviewer, Role: lease.Role,
		SessionGrant: digestOf(v2TrialGrantFromLease(d.policy.Project, lease)),
		AccessLog:    digestOf(output.Access), Teardown: digestOf(output.Teardown),
		AllowedInputs: slices.Clone(lease.AllowedInputs), InstructionsDigest: lease.InstructionsDigest,
		OpenedAt: output.Access.OpenedAt, ClosedAt: output.Access.ClosedAt,
		Usage: usage, CleanupConfirmed: true,
	}
	seal, err := evidence.SealOrderV2Trial(trial, lease.ScopeSeal, lease.CandidateSeal, d.journal.key)
	if err != nil {
		return out, fmt.Errorf("%w: cannot seal trial receipt: %v", ErrOrderV2Trial, err)
	}
	run := orderV2TrialRun{
		Guest: output.Guest, State: V2TrialClosed, Access: &output.Access, Teardown: &output.Teardown,
		Inputs: slices.Clone(output.Inputs), CleanupConfirmed: true, Usage: usage, Trial: &trial, Seal: &seal,
	}
	result, err := d.recordOrderV2TrialResult(plan, run)
	if err != nil {
		return out, err
	}
	out.Lease, out.Access, out.Teardown, out.Trial, out.Seal = result.Lease, result.Access, result.Teardown, &result.Trial, &result.Seal
	// Settle actual spend from the signed final measurement. A settlement
	// failure after the receipt is recorded is retried by replay/reconcile; a
	// teardown-only record never reaches this point.
	if _, settleErr := d.settleOrderV2TrialSignedUsage(orderID, lease.Effect, lease.Session, output.Guest, job.Meter.Model, output.Usage); settleErr != nil {
		return out, fmt.Errorf("%w: cannot settle trial signed usage: %v", ErrOrderV2Trial, settleErr)
	}
	return out, nil
}

// settleOrderV2TrialSignedUsage books only a verified signed final
// measurement. Teardown confirmation alone settles nothing.
func (d *V2Desk) settleOrderV2TrialSignedUsage(orderID, effect, session, guest, model string, usage OrderUsage) (V2SettlementResult, error) {
	if len(usage.Reservation.Signature) == 0 || len(usage.Completion.Signature) == 0 || guest == "" || session == "" || model == "" {
		return V2SettlementResult{Status: V2SettlementUnresolved}, errors.New("trial settlement requires a signed final measurement")
	}
	reservation, err := d.Reservation(orderID, effect)
	if err != nil {
		return V2SettlementResult{}, err
	}
	if reservation.Status == V2ReservationSettled {
		return V2SettlementResult{Status: V2SettlementSettled, Reservation: reservation, Replayed: true}, nil
	}
	return v2TrialSettle(d, V2Settlement{
		Order: orderID, EffectID: effect, Final: true, Usage: &usage, LeaseToken: session, Model: model,
	})
}

// ── coordinator trial RPC service and socket ────────────────────────────────

// V2TrialRPCRequest is one bounded request on the coordinator's private trial
// check/control socket. Neither the gateway nor the relay holds the journal
// signing key.
type V2TrialRPCRequest struct {
	Version        string                `json:"version"`
	Operation      string                `json:"operation"`
	Action         *V2TrialGatewayAction `json:"action,omitempty"`
	Order          string                `json:"order,omitempty"`
	Session        string                `json:"session,omitempty"`
	Guest          string                `json:"guest,omitempty"`
	Stage          string                `json:"stage,omitempty"`
	Grant          *V2TrialGrant         `json:"grant,omitempty"`
	JobID          string                `json:"job_id,omitempty"`
	ManifestDigest string                `json:"manifest_digest,omitempty"`
	ResultDigest   string                `json:"result_digest,omitempty"`
}

// V2TrialRPCResponse is one bounded response or signed control frame.
type V2TrialRPCResponse struct {
	Version string               `json:"version"`
	OK      bool                 `json:"ok"`
	Error   string               `json:"error,omitempty"`
	Begin   *V2TrialBeginResult  `json:"begin,omitempty"`
	Lease   *V2TrialLease        `json:"lease,omitempty"`
	Control *V2TrialControlFrame `json:"control,omitempty"`
}

// V2TrialService serves the coordinator's private trial RPC socket.
type V2TrialService struct {
	Desk      *V2Desk
	InputDir  string
	OutputDir string
	Relay     string
	Now       func() time.Time
	Limits    V2TrialLimits

	mu     sync.Mutex
	subs   map[chan V2TrialControlFrame]struct{}
	closed bool
}

// NewV2TrialService validates the coordinator trial service configuration
// before any listener opens.
func NewV2TrialService(desk *V2Desk) (*V2TrialService, error) {
	if desk == nil || len(desk.journal.key) != ed25519.PrivateKeySize {
		return nil, errors.New("V2 trial service requires the coordinator writer desk")
	}
	if _, _, err := desk.v2TrialPins(); err != nil {
		return nil, err
	}
	relay := strings.TrimSpace(desk.cfg.Orders.V2TrialRelay)
	if _, err := v2TrialRelayAddress(relay); err != nil {
		return nil, errors.New("V2 trial service requires orders.v2_trial_relay")
	}
	inputDir := strings.TrimSpace(desk.cfg.Orders.V2VerificationInputDir)
	if err := v2VerificationDir("input_dir", inputDir, true); err != nil {
		return nil, err
	}
	outputDir := strings.TrimSpace(desk.cfg.Orders.V2VerificationOutputDir)
	if err := v2VerificationDir("output_dir", outputDir, false); err != nil {
		return nil, err
	}
	if writablePathOverlap(inputDir, outputDir) {
		return nil, errors.New("V2 trial input and output directories overlap")
	}
	return &V2TrialService{
		Desk: desk, InputDir: inputDir, OutputDir: outputDir, Relay: relay,
		Now: func() time.Time { return desk.Now().UTC() }, Limits: defaultV2TrialLimits(),
		subs: map[chan V2TrialControlFrame]struct{}{},
	}, nil
}

func (s *V2TrialService) now() time.Time {
	if s != nil && s.Now != nil {
		return s.Now().UTC()
	}
	if s != nil && s.Desk != nil {
		return s.Desk.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *V2TrialService) subscribe() chan V2TrialControlFrame {
	ch := make(chan V2TrialControlFrame, 32)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.subs == nil {
		s.subs = map[chan V2TrialControlFrame]struct{}{}
	}
	s.subs[ch] = struct{}{}
	return ch
}

func (s *V2TrialService) unsubscribe(ch chan V2TrialControlFrame) {
	s.mu.Lock()
	delete(s.subs, ch)
	s.mu.Unlock()
}

func (s *V2TrialService) broadcast(frame V2TrialControlFrame) error {
	if len(s.Desk.journal.key) != ed25519.PrivateKeySize {
		return errors.New("trial service has no coordinator key")
	}
	if err := frame.Sign(s.Desk.journal.key); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for ch := range s.subs {
		select {
		case ch <- frame:
		default:
		}
	}
	return nil
}

// activeControls lists coordinator-signed open frames for live sessions so a
// restarted relay subscribes to the current authority without reading the
// journal.
func (s *V2TrialService) activeControls() ([]V2TrialControlFrame, error) {
	// Active sessions are re-announced by the gateway/worker lifecycle; a
	// restarted relay subscribes for subsequent signed control frames and
	// rechecks every grant through the Check RPC, so it never reads the journal.
	return nil, nil
}

func frameSign(grant *V2TrialGrant, key ed25519.PrivateKey) error {
	return SignV2TrialGrant(grant, key)
}

func (s *V2TrialService) gatewayAction(action V2TrialGatewayAction) error {
	if !s.Desk.hasV2Profile() {
		return errors.New("V2 trial requires the validated operator profile")
	}
	key, err := v2TrialGatewayKeyFor(s.Desk)
	if err != nil {
		return err
	}
	if err = VerifyV2TrialGatewayAction(action, key, s.Desk.policy.Project, s.now(), v2TrialGatewayActionWindow); err != nil {
		return err
	}
	if tenant := s.Desk.policy.Approvals.Tenant; tenant != "" && action.TenantID != "" && action.TenantID != tenant {
		return errors.New("V2 trial action names another tenant")
	}
	return nil
}

func (s *V2TrialService) handle(ctx context.Context, req V2TrialRPCRequest) (V2TrialRPCResponse, error) {
	response := V2TrialRPCResponse{Version: V2TrialRPCSchema}
	if s == nil || s.Desk == nil {
		return response, errors.New("trial service is unavailable")
	}
	if req.Version != V2TrialRPCSchema {
		return response, errors.New("wrong trial RPC version")
	}
	switch req.Operation {
	case V2TrialRPCOpBegin:
		if req.Action == nil || req.Action.Purpose != V2TrialPurposeBegin {
			return response, errors.New("malformed trial begin request")
		}
		if err := s.gatewayAction(*req.Action); err != nil {
			return response, err
		}
		order, _, err := s.Desk.Load(req.Action.Order)
		if err != nil {
			return response, err
		}
		scopeRecord, err := s.Desk.CurrentOrderV2Scope(order.ID)
		if err != nil {
			return response, fmt.Errorf("trial scope is not authorized: %w", err)
		}
		scopeSeal := scopeRecord.Seal
		_, record, _, err := s.Desk.v2PackageCandidate(order)
		if err != nil {
			return response, err
		}
		candidateSeal, err := s.Desk.v2ClosureLoadSeal(record.Seal)
		if err != nil {
			return response, err
		}
		if req.Action.CandidateDigest != "" && req.Action.CandidateDigest != candidateSeal.Digest {
			return response, errors.New("requested candidate is not the current published candidate")
		}
		eventID := v2TrialGatewayEventID(*req.Action, "trialbeg")
		sessionID := v2TrialSessionID(order.ID, req.Action.Assignment, candidateSeal.Digest, eventID)
		priorState, _ := order.trialState()
		_, already := priorState.Sessions[sessionID]
		begin, err := s.Desk.BeginOrderV2Trial(ctx, V2TrialBeginRequest{
			OrderID: order.ID, EventID: eventID, Principal: req.Action.Person,
			Assignment: req.Action.Assignment, CandidateDigest: req.Action.CandidateDigest,
			ScopeSeal: scopeSeal, CandidateSeal: candidateSeal,
		})
		if err != nil {
			return response, err
		}
		// The reviewer-bound grant opens the relay only after the coordinator
		// has recorded the lease and reserved the ceiling. A replayed begin
		// returns the recorded session without re-opening the relay.
		if !already {
			open := V2TrialControlFrame{Version: v2TrialControlVersion, Type: v2TrialControlAuthorize, Grant: &begin.Grant}
			if err = s.broadcast(open); err != nil {
				return response, err
			}
			// Best-effort wake of the coordinator workflow so the prepared job
			// reaches the verification queue promptly instead of waiting for the
			// next journal scan. The journal remains authoritative.
			if s.Desk != nil {
				wakeCfg := s.Desk.cfg
				go func() {
					wctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
					defer cancel()
					_ = WakeV2Flow(wctx, wakeCfg, order.ID)
				}()
			}
		}
		response.OK = true
		response.Begin = &begin
		return response, nil
	case V2TrialRPCOpEnd:
		if req.Action == nil || req.Action.Purpose != V2TrialPurposeEnd {
			return response, errors.New("malformed trial end request")
		}
		if err := s.gatewayAction(*req.Action); err != nil {
			return response, err
		}
		eventID := v2TrialGatewayEventID(*req.Action, "trialend")
		lease, err := s.Desk.EndOrderV2Trial(ctx, req.Action.Order, req.Action.Session, req.Action.Person, eventID)
		if err != nil {
			return response, err
		}
		closeFrame := V2TrialControlFrame{Version: v2TrialControlVersion, Type: v2TrialControlClose, Session: lease.Session, Reason: "reviewer ended the trial session"}
		if err = s.broadcast(closeFrame); err != nil {
			return response, err
		}
		response.OK, response.Lease = true, &lease
		return response, nil
	case V2TrialRPCOpCheck:
		if req.Grant == nil {
			return response, errors.New("trial check requires a grant")
		}
		if err := s.Desk.CheckOrderV2TrialGrant(ctx, *req.Grant, req.Stage, req.Guest); err != nil {
			return response, err
		}
		response.OK = true
		return response, nil
	case V2TrialRPCOpAttach:
		lease, err := s.Desk.AttachOrderV2TrialGuest(ctx, req.Order, req.Session, req.Guest)
		if err != nil {
			return response, err
		}
		response.OK, response.Lease = true, &lease
		return response, nil
	case V2TrialRPCOpStatus:
		lease, err := s.Desk.loadTrialLeaseRequired(req.Order, req.Session)
		if err != nil {
			return response, err
		}
		response.OK, response.Lease = true, &lease
		return response, nil
	default:
		return response, errors.New("unknown trial RPC operation")
	}
}

func (s *V2TrialService) recordResult(ctx context.Context, req V2TrialRPCRequest) (V2TrialRPCResponse, error) {
	response := V2TrialRPCResponse{Version: V2TrialRPCSchema}
	result, err := s.Desk.RecordOrderV2TrialWorkerResult(ctx, req.Order, req.Session, req.JobID, req.ManifestDigest, req.ResultDigest)
	if err != nil {
		return response, err
	}
	response.OK, response.Lease = true, &result.Lease
	return response, nil
}

// Serve serves the private trial check/control socket until the context ends.
func (s *V2TrialService) Serve(ctx context.Context, socket string) error {
	return s.serve(ctx, socket, nil)
}

func (s *V2TrialService) serve(ctx context.Context, socket string, ready func()) error {
	if s == nil || s.Desk == nil {
		return errors.New("trial service is unavailable")
	}
	if err := s.Desk.validateTrialSocket(socket); err != nil {
		return err
	}
	listener, err := net.Listen("unix", socket)
	if err != nil {
		return err
	}
	defer func() {
		_ = listener.Close()
		_ = os.Remove(socket)
	}()
	if err = os.Chmod(socket, 0600); err != nil {
		return err
	}
	if info, statErr := os.Lstat(socket); statErr != nil || info.Mode()&os.ModeSocket == 0 || info.Mode().Perm()&0077 != 0 {
		return errors.New("V2 trial socket is not private")
	}
	if ready != nil {
		ready()
	}
	stop := context.AfterFunc(ctx, func() { _ = listener.Close() })
	defer stop()
	var pending sync.WaitGroup
	limit := make(chan struct{}, 8)
	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				pending.Wait()
				return nil
			}
			return err
		}
		select {
		case limit <- struct{}{}:
		default:
			_ = conn.Close()
			continue
		}
		pending.Add(1)
		go func() {
			defer pending.Done()
			defer func() { <-limit }()
			s.handleConn(ctx, conn)
		}()
	}
}

func (d *V2Desk) validateTrialSocket(socket string) error {
	if socket == "" || !filepath.IsAbs(socket) || filepath.Clean(socket) != socket {
		return errors.New("V2 trial socket must be an absolute canonical path")
	}
	dir := filepath.Dir(socket)
	real, err := filepath.EvalSymlinks(dir)
	if err != nil || real != dir {
		return errors.New("V2 trial socket needs a canonical directory")
	}
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return errors.New("V2 trial socket needs a private directory")
	}
	if _, err = os.Lstat(socket); !errors.Is(err, os.ErrNotExist) {
		return errors.New("V2 trial socket path already exists")
	}
	return nil
}

func (s *V2TrialService) handleConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(v2TrialRPCConnTimeout))
	if err := checkOrderGatewayPeer(conn); err != nil {
		return
	}
	var request V2TrialRPCRequest
	if err := readV2TrialRPCFrame(conn, &request); err != nil {
		_ = writeV2TrialRPCFrame(conn, V2TrialRPCResponse{Version: V2TrialRPCSchema, Error: "malformed"})
		return
	}
	if request.Operation == V2TrialRPCOpRelay {
		s.serveRelaySubscription(ctx, conn)
		return
	}
	response, err := s.handle(ctx, request)
	if err != nil {
		response = V2TrialRPCResponse{Version: V2TrialRPCSchema, Error: v2TrialRPCErrorClass(err)}
	}
	_ = writeV2TrialRPCFrame(conn, response)
}

func (s *V2TrialService) serveRelaySubscription(ctx context.Context, conn net.Conn) {
	ch := s.subscribe()
	defer s.unsubscribe(ch)
	_ = conn.SetDeadline(time.Time{})
	// Replay currently active sessions so a restarted relay receives open
	// authority frames without reading the journal.
	if frames, err := s.activeControls(); err == nil {
		for _, frame := range frames {
			if writeV2TrialRPCFrame(conn, V2TrialRPCResponse{Version: V2TrialRPCSchema, OK: true, Control: &frame}) != nil {
				return
			}
		}
	}
	for {
		select {
		case <-ctx.Done():
			return
		case frame, ok := <-ch:
			if !ok {
				return
			}
			if writeV2TrialRPCFrame(conn, V2TrialRPCResponse{Version: V2TrialRPCSchema, OK: true, Control: &frame}) != nil {
				return
			}
		}
	}
}

func v2TrialRPCErrorClass(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, ErrV2ActivationRefused):
		return "activation-refused"
	case errors.Is(err, ErrOrderV2TrialCleanup):
		return "cleanup"
	case errors.Is(err, os.ErrNotExist):
		return "not-found"
	case strings.Contains(err.Error(), "expired"):
		return "expired"
	case strings.Contains(strings.ToLower(err.Error()), "revoked"), strings.Contains(strings.ToLower(err.Error()), "retired"):
		return "revoked"
	default:
		return "refused"
	}
}

func writeV2TrialRPCFrame(w io.Writer, value any) error {
	raw, err := json.Marshal(value)
	if err != nil || len(raw) == 0 || len(raw) > v2TrialRPCFrameMax {
		return errors.New("invalid V2 trial RPC frame")
	}
	var head [4]byte
	binary.BigEndian.PutUint32(head[:], uint32(len(raw)))
	if _, err = w.Write(head[:]); err != nil {
		return err
	}
	_, err = w.Write(raw)
	return err
}

func readV2TrialRPCFrame(r io.Reader, value any) error {
	var head [4]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return err
	}
	size := binary.BigEndian.Uint32(head[:])
	if size == 0 || size > v2TrialRPCFrameMax {
		return errors.New("invalid V2 trial RPC frame")
	}
	raw := make([]byte, size)
	if _, err := io.ReadFull(r, raw); err != nil {
		return err
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(value); err != nil {
		return err
	}
	if decoder.Decode(new(any)) != io.EOF {
		return errors.New("trailing V2 trial RPC data")
	}
	return nil
}

// V2TrialClient is the gateway/relay-side client for the coordinator's
// private trial socket. It holds no journal signing key.
type V2TrialClient struct {
	socket  string
	timeout time.Duration
}

// NewV2TrialClient validates a private trial socket path.
func NewV2TrialClient(socket string) (*V2TrialClient, error) {
	if strings.TrimSpace(socket) == "" || !filepath.IsAbs(socket) || filepath.Clean(socket) != socket || len(socket) > 4096 {
		return nil, errors.New("V2 trial socket must be an absolute canonical path")
	}
	return &V2TrialClient{socket: socket, timeout: v2TrialRPCConnTimeout}, nil
}

func (c *V2TrialClient) call(ctx context.Context, request V2TrialRPCRequest) (V2TrialRPCResponse, error) {
	var response V2TrialRPCResponse
	if c == nil || c.socket == "" {
		return response, errors.New("V2 trial client is not configured")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	timeout := c.timeout
	if timeout <= 0 {
		timeout = v2TrialRPCConnTimeout
	}
	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var dialer net.Dialer
	conn, err := dialer.DialContext(dialCtx, "unix", c.socket)
	if err != nil {
		return response, errors.New("V2 trial service is unavailable")
	}
	defer conn.Close()
	stop := context.AfterFunc(dialCtx, func() { _ = conn.Close() })
	defer stop()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	request.Version = V2TrialRPCSchema
	if err = writeV2TrialRPCFrame(conn, request); err != nil {
		return response, err
	}
	if err = readV2TrialRPCFrame(conn, &response); err != nil {
		return response, err
	}
	if response.Version != V2TrialRPCSchema || !response.OK {
		class := response.Error
		if class == "" {
			class = "refused"
		}
		return response, &V2TrialRPCError{Class: class}
	}
	return response, nil
}

// V2TrialRPCError reports a classified refusal from the trial socket.
type V2TrialRPCError struct{ Class string }

func (e *V2TrialRPCError) Error() string { return "V2 trial service refused the request: " + e.Class }

func (c *V2TrialClient) Begin(ctx context.Context, action V2TrialGatewayAction) (V2TrialBeginResult, error) {
	var out V2TrialBeginResult
	response, err := c.call(ctx, V2TrialRPCRequest{Operation: V2TrialRPCOpBegin, Action: &action})
	if err != nil {
		return out, err
	}
	if response.Begin == nil {
		return out, errors.New("V2 trial service returned no session")
	}
	return *response.Begin, nil
}

func (c *V2TrialClient) End(ctx context.Context, action V2TrialGatewayAction) (V2TrialLease, error) {
	var out V2TrialLease
	response, err := c.call(ctx, V2TrialRPCRequest{Operation: V2TrialRPCOpEnd, Action: &action})
	if err != nil {
		return out, err
	}
	if response.Lease == nil {
		return out, errors.New("V2 trial service returned no lease")
	}
	return *response.Lease, nil
}

func (c *V2TrialClient) Check(ctx context.Context, grant V2TrialGrant, stage, guest string) error {
	_, err := c.call(ctx, V2TrialRPCRequest{Operation: V2TrialRPCOpCheck, Grant: &grant, Stage: stage, Guest: guest})
	return err
}

func (c *V2TrialClient) Attach(ctx context.Context, order, session, guest string) (V2TrialLease, error) {
	var out V2TrialLease
	response, err := c.call(ctx, V2TrialRPCRequest{Operation: V2TrialRPCOpAttach, Order: order, Session: session, Guest: guest})
	if err != nil {
		return out, err
	}
	if response.Lease == nil {
		return out, errors.New("V2 trial service returned no lease")
	}
	return *response.Lease, nil
}

func (c *V2TrialClient) Status(ctx context.Context, order, session string) (V2TrialLease, error) {
	var out V2TrialLease
	response, err := c.call(ctx, V2TrialRPCRequest{Operation: V2TrialRPCOpStatus, Order: order, Session: session})
	if err != nil {
		return out, err
	}
	if response.Lease == nil {
		return out, errors.New("V2 trial service returned no lease")
	}
	return *response.Lease, nil
}

func (c *V2TrialClient) RecordResult(ctx context.Context, order, session, jobID, manifestDigest, resultDigest string) (V2TrialLease, error) {
	var out V2TrialLease
	response, err := c.call(ctx, V2TrialRPCRequest{
		Operation: "record", Order: order, Session: session, JobID: jobID,
		ManifestDigest: manifestDigest, ResultDigest: resultDigest,
	})
	if err != nil {
		return out, err
	}
	if response.Lease == nil {
		return out, errors.New("V2 trial service returned no lease")
	}
	return *response.Lease, nil
}

// SubscribeRelay opens the private relay control subscription and invokes fn
// for every coordinator-signed control frame. The connection stays open until
// ctx ends.
func (c *V2TrialClient) SubscribeRelay(ctx context.Context, fn func(V2TrialControlFrame) error) error {
	if c == nil || c.socket == "" {
		return errors.New("V2 trial client is not configured")
	}
	if fn == nil {
		return errors.New("trial relay control callback is required")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "unix", c.socket)
	if err != nil {
		return errors.New("V2 trial control service is unavailable")
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if err = writeV2TrialRPCFrame(conn, V2TrialRPCRequest{Version: V2TrialRPCSchema, Operation: V2TrialRPCOpRelay}); err != nil {
		return err
	}
	for {
		var response V2TrialRPCResponse
		if err = readV2TrialRPCFrame(conn, &response); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		}
		if response.Version != V2TrialRPCSchema || !response.OK || response.Control == nil {
			if response.Error != "" {
				return &V2TrialRPCError{Class: response.Error}
			}
			return errors.New("invalid trial control frame")
		}
		if err = fn(*response.Control); err != nil {
			return err
		}
	}
}

// startV2TrialSocket starts the coordinator trial service beside the worker.
func startV2TrialSocket(ctx context.Context, cfg Config, desk *V2Desk) (func(), error) {
	if cfg.Orders.V2TrialSocket == "" {
		return func() {}, nil
	}
	service, err := NewV2TrialService(desk)
	if err != nil {
		return nil, err
	}
	serverCtx, cancel := context.WithCancel(ctx)
	ready := make(chan struct{})
	done := make(chan error, 1)
	var once sync.Once
	go func() {
		done <- service.serve(serverCtx, cfg.Orders.V2TrialSocket, func() {
			once.Do(func() { close(ready) })
		})
	}()
	select {
	case <-ready:
		return func() {
			cancel()
			select {
			case <-done:
			case <-time.After(v2TrialRPCConnTimeout):
			}
		}, nil
	case err := <-done:
		cancel()
		if err == nil {
			err = errors.New("V2 trial socket stopped before ready")
		}
		return nil, err
	case <-ctx.Done():
		cancel()
		<-done
		return nil, ctx.Err()
	}
}

// BroadcastRevoke sends a coordinator-signed revoke control frame to every
// subscribed relay, for example when an assignment is withdrawn, the reviewer
// role is lost, the guest is replaced, or worker loss reconciliation retires
// the session. The relay verifies the signature and closes the session.
func (s *V2TrialService) BroadcastRevoke(session, reason string) error {
	if s == nil || !orderName.MatchString(session) || strings.TrimSpace(reason) == "" || len(reason) > 256 {
		return errors.New("invalid trial revoke control request")
	}
	return s.broadcast(V2TrialControlFrame{
		Version: v2TrialControlVersion, Type: v2TrialControlRevoke, Session: session, Reason: reason,
	})
}

// RevokeTrial tears down owned trial guests and sends a coordinator-signed
// revoke control frame to subscribers for every leased/revoked session. It is
// the coordinator-owned revocation path for assignment withdrawal, role loss,
// candidate replacement and reconciliation.
func (s *V2TrialService) RevokeTrial(ctx context.Context, provider sandbox.Provider, transport *V2TrialTransport, in OrderV2TrialRevokeInput) ([]V2TrialLease, error) {
	if s == nil || s.Desk == nil {
		return nil, errors.New("V2 trial service is not configured")
	}
	leases, err := s.Desk.RevokeOrderV2Trial(ctx, provider, transport, in)
	if err != nil {
		return nil, err
	}
	for _, lease := range leases {
		if lease.Session == "" {
			continue
		}
		reason := in.Reason
		if reason == "" {
			reason = "coordinator revoked the trial session"
		}
		_ = s.BroadcastRevoke(lease.Session, reason)
	}
	return leases, nil
}
