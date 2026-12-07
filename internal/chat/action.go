// Package chat defines the factory's chat-approval contract and its Microsoft
// Teams adapter.
//
// A chat decision is a provider fact, never authority by itself. The lifecycle
// may accept a human decision from Teams only after the adapter has verified
// the trusted ingress transport, the configured tenant, a human account type,
// the operator-managed Teams-to-GitHub link, the signature over the canonical
// card-action payload, the bounded replay window, the card expiry, the
// single-use nonce and the exact approval binding (change, artifact digest,
// approved head, spec hash, policy digest and deployment target).
//
// # The lifecycle seam
//
// The lifecycle layer owns durable approval records and GitHub permissions;
// this package is the lower-level provider adapter. The expected integration is:
//
//  1. SendApprovalRequest posts one Adaptive Card with a signed approve action
//     and a signed reject action, and returns the nonce, message id and expiry
//     for the caller to record with the approval request it sent.
//  2. The trusted Teams ingress hands one raw inbound HTTP request to
//     Teams.VerifyAction together with the Binding the lifecycle expects for the
//     current artifact.
//  3. A non-nil VerifiedDecision is a verified provider fact: the linked GitHub
//     login as an identity.Actor (forge source, verified), the decision, the
//     exact binding, the nonce, the tenant/user facts and the times. The caller
//     maps it into a durable factory approval record, resolves the linked
//     login's repository permission through the forge provider, and records
//     AccountType "User". This adapter never verifies GitHub repository
//     permission and never writes factory state.
//
// The caller must make the approval record id deterministic from the decision
// nonce (or configure a durable nonce store directory) so a process restart
// cannot turn a replayed card action into a second approval.
//
// # Signing and canonicalization
//
// Card actions are signed with HMAC-SHA256 using the operator's private signing
// key file. The signed bytes are the JSON encoding of canonicalCardAction: a
// fixed-order struct with the binding flattened and times rendered as
// RFC3339Nano UTC strings. No map is involved, so the sender and verifier can
// never disagree about ordering or omission. Every authority-bearing field
// (binding, decision, nonce, issued-at, expires-at and version) is signed; a
// modified field fails verification instead of becoming a different approval.
package chat

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/mitkox/esf/internal/identity"
)

// ChannelTeams is the channel recorded on a decision delivered through Teams.
const ChannelTeams = "teams"

// AccountTypeUser is the only provider account type that can satisfy a human
// approval. A bot account is refused even when the provider verified it.
const AccountTypeUser = "User"

// ActionVersion is the only card-action payload version this binary signs or
// accepts. An unknown version fails closed.
const ActionVersion = 1

// SignaturePrefix identifies an HMAC-SHA256 card-action signature. The
// canonical payload covered by it is documented on canonicalCardAction.
const SignaturePrefix = "hmac-sha256="

// Contract defaults and bounds. They are shared by configuration validation,
// the sender and the verifier so the three cannot drift.
const (
	DefaultReplayWindow = 5 * time.Minute
	DefaultCardExpiry   = time.Hour
	MinReplayWindow     = time.Second
	MaxReplayWindow     = time.Hour
	MinCardExpiry       = time.Minute
	MaxCardExpiry       = 7 * 24 * time.Hour
	maxBindingBytes     = 512
	maxNonceBytes       = 128
	maxSummaryBytes     = 1000
	maxActionBodyBytes  = 1 << 20
	defaultRequestTime  = 10 * time.Second
)

// Decision is the human decision a verified card action carries.
type Decision string

const (
	// DecisionApprove accepts the reviewed artifact.
	DecisionApprove Decision = "approve"
	// DecisionReject rejects it.
	DecisionReject Decision = "reject"
)

// Valid reports whether the decision is one this binary understands.
func (d Decision) Valid() bool {
	return d == DecisionApprove || d == DecisionReject
}

// Capabilities declares which chat-approval operations an adapter implements.
// A caller must check a capability before using the matching method.
type Capabilities struct {
	// SendApprovalRequest reports that the adapter can publish an approval
	// request into the chat surface.
	SendApprovalRequest bool `json:"send_approval_request"`
	// ReadDecision reports that the adapter can read a human decision back from
	// the chat surface.
	ReadDecision bool `json:"read_decision"`
	// VerifyCardAction reports that a decision is accepted only from a signed
	// Adaptive Card action.
	VerifyCardAction bool `json:"verify_card_action"`
}

// ChatApproval is the provider-agnostic chat-approval contract. Implementations
// return provider facts; durable approval authority stays with the lifecycle.
type ChatApproval interface {
	// Name is the provider name recorded as the approval channel.
	Name() string
	// Capabilities reports what the adapter supports.
	Capabilities() Capabilities
	// SendApprovalRequest publishes one approval request.
	SendApprovalRequest(ctx context.Context, req ApprovalRequest) (SentRequest, error)
	// VerifyAction verifies one inbound provider callback request against the
	// binding the lifecycle expects for the current artifact. It returns a
	// decision only when every transport, identity, signature, replay, expiry
	// and binding check passes.
	VerifyAction(r *http.Request, expected Binding) (VerifiedDecision, error)
}

// Binding is the exact artifact binding an approval decision authorizes. It
// uses the same names as the factory's durable approval record so the lifecycle
// can map a verified decision without interpretation.
type Binding struct {
	ChangeID         string `json:"change_id"`
	ArtifactDigest   string `json:"artifact_digest"`
	ApprovedHead     string `json:"approved_head"`
	SpecHash         string `json:"spec_hash,omitempty"`
	PolicyDigest     string `json:"policy_digest"`
	DeploymentTarget string `json:"deployment_target,omitempty"`
}

// Validate rejects a binding that cannot identify one review target. Every
// value is compared exactly; surrounding whitespace is refused rather than
// silently normalized, so a card and the expected binding cannot agree after
// normalization but differ on the wire.
func (b Binding) Validate() error {
	var problems []string
	for _, required := range []struct {
		field string
		value string
	}{
		{"change_id", b.ChangeID},
		{"artifact_digest", b.ArtifactDigest},
		{"approved_head", b.ApprovedHead},
		{"policy_digest", b.PolicyDigest},
	} {
		if err := validateRequiredBindingValue(required.field, required.value); err != nil {
			problems = append(problems, err.Error())
		}
	}
	for _, optional := range []struct {
		field string
		value string
	}{
		{"spec_hash", b.SpecHash},
		{"deployment_target", b.DeploymentTarget},
	} {
		if err := validateOptionalBindingValue(optional.field, optional.value); err != nil {
			problems = append(problems, err.Error())
		}
	}
	if len(problems) > 0 {
		return errors.New("chat: binding: " + strings.Join(problems, "; "))
	}
	return nil
}

// ApprovalRequest is one approval request to publish into the chat surface.
type ApprovalRequest struct {
	// Binding is the exact artifact the recipient is asked to judge.
	Binding Binding `json:"binding"`
	// ConversationID is the operator-configured destination. It is never read
	// from an untrusted payload.
	ConversationID string `json:"conversation_id"`
	// Summary is optional human-readable context for the card. It is display
	// text only and is never part of the binding.
	Summary string `json:"summary,omitempty"`
	// Nonce, when empty, is generated by the adapter. A caller-supplied nonce
	// lets the approval request record its identity before the card is sent.
	Nonce string `json:"nonce,omitempty"`
	// ExpiresAt, when zero, is now plus the configured card expiry. A value
	// beyond the configured card expiry is refused.
	ExpiresAt time.Time `json:"expires_at,omitempty"`
}

// SentRequest is the provider receipt for one published approval request.
type SentRequest struct {
	Channel        string    `json:"channel"`
	ConversationID string    `json:"conversation_id"`
	MessageID      string    `json:"message_id,omitempty"`
	Nonce          string    `json:"nonce"`
	IssuedAt       time.Time `json:"issued_at"`
	ExpiresAt      time.Time `json:"expires_at"`
}

// VerifiedDecision is one verified provider decision. It is evidence of what a
// linked human decided in Teams, not authorization to merge: the caller still
// resolves repository permission and writes the durable approval record.
type VerifiedDecision struct {
	Channel  string   `json:"channel"`
	Decision Decision `json:"decision"`
	Binding  Binding  `json:"binding"`
	Nonce    string   `json:"nonce"`
	// Actor is the linked GitHub account of record. Source is forge and
	// Verified is true because the tenant link was verified; repository
	// permission is a separate forge fact the caller must resolve.
	Actor identity.Actor `json:"actor"`
	// AccountType is the provider account-type claim. Only "User" is accepted.
	AccountType string `json:"account_type"`
	// RepositoryPermissionVerified is always false: Teams verifies the tenant
	// identity and human account type, not forge repository permission. The
	// caller must resolve the linked login's permission through the forge
	// provider before recording an approval.
	RepositoryPermissionVerified bool `json:"repository_permission_verified"`
	// Teams identity facts. They are kept for audit and are not the approver of
	// record; Actor is the linked GitHub account.
	TeamsTenantID          string    `json:"teams_tenant_id"`
	TeamsUserID            string    `json:"teams_user_id"`
	TeamsUserName          string    `json:"teams_user_name,omitempty"`
	TeamsUserPrincipalName string    `json:"teams_user_principal_name,omitempty"`
	ConversationID         string    `json:"conversation_id,omitempty"`
	MessageID              string    `json:"message_id,omitempty"`
	IssuedAt               time.Time `json:"issued_at"`
	ExpiresAt              time.Time `json:"expires_at"`
	VerifiedAt             time.Time `json:"verified_at"`
}

// UserLink is one operator-managed Teams-to-GitHub link. A Teams user may act
// for exactly one GitHub account, and a GitHub account is linked from exactly
// one Teams user per tenant.
type UserLink struct {
	TenantID          string `json:"tenant_id"`
	UserID            string `json:"user_id"`
	UserPrincipalName string `json:"user_principal_name,omitempty"`
	GitHubLogin       string `json:"github_login"`
}

// Validate checks one link entry.
func (l UserLink) Validate() error {
	var problems []string
	if !tenantIDPattern.MatchString(strings.TrimSpace(l.TenantID)) {
		problems = append(problems, "tenant_id must be an Azure AD tenant GUID")
	}
	switch {
	case strings.TrimSpace(l.UserID) == "":
		problems = append(problems, "user_id is required")
	case l.UserID != strings.TrimSpace(l.UserID):
		problems = append(problems, "user_id must not have leading or trailing whitespace")
	case len(l.UserID) > maxBindingBytes:
		problems = append(problems, fmt.Sprintf("user_id exceeds %d bytes", maxBindingBytes))
	case containsControl(l.UserID):
		problems = append(problems, "user_id must not contain control characters")
	}
	if l.UserPrincipalName != "" {
		if l.UserPrincipalName != strings.TrimSpace(l.UserPrincipalName) {
			problems = append(problems, "user_principal_name must not have leading or trailing whitespace")
		} else if len(l.UserPrincipalName) > maxBindingBytes {
			problems = append(problems, fmt.Sprintf("user_principal_name exceeds %d bytes", maxBindingBytes))
		} else if containsControl(l.UserPrincipalName) {
			problems = append(problems, "user_principal_name must not contain control characters")
		}
	}
	if !githubLoginPattern.MatchString(l.GitHubLogin) {
		problems = append(problems, "github_login must be a valid GitHub login")
	}
	if len(problems) > 0 {
		return errors.New("chat: links file: " + strings.Join(problems, "; "))
	}
	return nil
}

// LinkFile is the versioned on-disk link configuration.
type LinkFile struct {
	Version int        `json:"version"`
	Links   []UserLink `json:"links"`
}

// Refusal sentinels. Callers classify a refused decision with errors.Is; every
// message is bounded and contains no secret or raw payload.
var (
	ErrCapabilityUnavailable = errors.New("chat: adapter capability is disabled")
	ErrMalformedAction       = errors.New("chat: malformed card action")
	ErrBareMessage           = errors.New("chat: a bare chat message is not an approval")
	ErrUnverifiedTransport   = errors.New("chat: inbound transport is not verified")
	ErrWrongTenant           = errors.New("chat: inbound tenant is not the configured tenant")
	ErrUnlinkedUser          = errors.New("chat: Teams user is not linked to a GitHub account")
	ErrNonHumanActor         = errors.New("chat: provider account type is not a human user")
	ErrInvalidSignature      = errors.New("chat: card action signature is invalid")
	ErrStaleAction           = errors.New("chat: card action is outside the replay window")
	ErrExpiredCard           = errors.New("chat: approval card has expired")
	ErrActionReplay          = errors.New("chat: card action was already used")
	ErrBindingMismatch       = errors.New("chat: card action binding does not match the expected artifact")
)

// CardAction is the signed payload carried by one Adaptive Card action. The
// canonical bytes covered by the HMAC are the JSON encoding of canonicalCardAction;
// they exclude Signature. Because every authority-bearing field is signed, a
// modified artifact, head, spec, policy, target, decision, nonce or time fails
// verification rather than becoming a different approval.
type CardAction struct {
	Version   int       `json:"version"`
	Binding   Binding   `json:"binding"`
	Decision  Decision  `json:"decision"`
	Nonce     string    `json:"nonce"`
	IssuedAt  time.Time `json:"issued_at"`
	ExpiresAt time.Time `json:"expires_at"`
	Signature string    `json:"signature"`
}

// canonicalCardAction is the fixed-order JSON projection that the HMAC covers.
// It is deliberately a struct, never a map, so field order and omission cannot
// vary between the sender and the verifier.
type canonicalCardAction struct {
	Version          int    `json:"version"`
	ChangeID         string `json:"change_id"`
	ArtifactDigest   string `json:"artifact_digest"`
	ApprovedHead     string `json:"approved_head"`
	SpecHash         string `json:"spec_hash"`
	PolicyDigest     string `json:"policy_digest"`
	DeploymentTarget string `json:"deployment_target"`
	Decision         string `json:"decision"`
	Nonce            string `json:"nonce"`
	IssuedAt         string `json:"issued_at"`
	ExpiresAt        string `json:"expires_at"`
}

// CanonicalBytes returns the exact bytes the action signature covers.
func (a CardAction) CanonicalBytes() ([]byte, error) {
	if a.IssuedAt.IsZero() || a.ExpiresAt.IsZero() {
		return nil, fmt.Errorf("%w: issued_at and expires_at are required", ErrMalformedAction)
	}
	return json.Marshal(canonicalCardAction{
		Version:          a.Version,
		ChangeID:         a.Binding.ChangeID,
		ArtifactDigest:   a.Binding.ArtifactDigest,
		ApprovedHead:     a.Binding.ApprovedHead,
		SpecHash:         a.Binding.SpecHash,
		PolicyDigest:     a.Binding.PolicyDigest,
		DeploymentTarget: a.Binding.DeploymentTarget,
		Decision:         string(a.Decision),
		Nonce:            a.Nonce,
		IssuedAt:         a.IssuedAt.UTC().Format(time.RFC3339Nano),
		ExpiresAt:        a.ExpiresAt.UTC().Format(time.RFC3339Nano),
	})
}

// SignAction returns the signature value for one card action.
func SignAction(secret []byte, action CardAction) (string, error) {
	if len(secret) == 0 {
		return "", errors.New("chat: card action signing secret is required")
	}
	canonical, err := action.CanonicalBytes()
	if err != nil {
		return "", err
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write(canonical)
	return SignaturePrefix + hex.EncodeToString(mac.Sum(nil)), nil
}

// VerifyActionSignature reports whether signature is a valid HMAC for the
// canonical action payload. The comparison is constant time, and an empty
// secret never verifies.
func VerifyActionSignature(secret []byte, action CardAction, signature string) bool {
	if len(secret) == 0 {
		return false
	}
	canonical, err := action.CanonicalBytes()
	if err != nil {
		return false
	}
	normalized := strings.TrimSpace(signature)
	if len(normalized) < len(SignaturePrefix) || !strings.EqualFold(normalized[:len(SignaturePrefix)], SignaturePrefix) {
		return false
	}
	provided := strings.ToLower(normalized[len(SignaturePrefix):])
	if len(provided) != hex.EncodedLen(sha256.Size) {
		return false
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write(canonical)
	expected := hex.EncodeToString(mac.Sum(nil))
	return hmac.Equal([]byte(expected), []byte(provided))
}

// NonceStore enforces single-use card actions. Consume must return
// ErrActionReplay when the nonce was already consumed.
type NonceStore interface {
	Consume(nonce string, now time.Time) error
}

// MemoryNonceStore is a process-local single-use nonce set. It is suitable for
// tests; a production adapter should configure a durable directory so a restart
// cannot re-admit a replay.
type MemoryNonceStore struct {
	mu        sync.Mutex
	seen      map[string]time.Time
	retention time.Duration
}

// NewMemoryNonceStore returns a process-local nonce store.
func NewMemoryNonceStore(retention time.Duration) *MemoryNonceStore {
	return &MemoryNonceStore{seen: map[string]time.Time{}, retention: retention}
}

// Consume records a nonce once.
func (s *MemoryNonceStore) Consume(nonce string, now time.Time) error {
	if s == nil {
		return errors.New("chat: nonce store is required")
	}
	if !validNonce(nonce) {
		return fmt.Errorf("%w: the action nonce is missing or malformed", ErrMalformedAction)
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.seen == nil {
		s.seen = map[string]time.Time{}
	}
	if s.retention > 0 {
		for seen, at := range s.seen {
			if now.Sub(at) > s.retention {
				delete(s.seen, seen)
			}
		}
	}
	if _, ok := s.seen[nonce]; ok {
		return ErrActionReplay
	}
	s.seen[nonce] = now
	return nil
}

// FileNonceStore is a durable single-use nonce set with one owner-only file per
// nonce. Created with O_EXCL, so two concurrent consumers cannot both win.
type FileNonceStore struct {
	dir       string
	retention time.Duration
	mu        sync.Mutex
	lastPrune time.Time
}

// NewFileNonceStore returns a durable nonce store rooted at dir.
func NewFileNonceStore(dir string, retention time.Duration) (*FileNonceStore, error) {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return nil, errors.New("chat: nonce store directory is required")
	}
	if retention <= 0 {
		return nil, errors.New("chat: nonce store retention must be positive")
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("chat: resolve nonce store directory: %w", err)
	}
	if err := os.MkdirAll(abs, 0o700); err != nil {
		return nil, fmt.Errorf("chat: create nonce store directory: %w", err)
	}
	info, err := os.Stat(abs)
	if err != nil {
		return nil, fmt.Errorf("chat: stat nonce store directory: %w", err)
	}
	if !info.IsDir() {
		return nil, errors.New("chat: nonce store path is not a directory")
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("chat: nonce store directory mode %04o is accessible outside its owner", info.Mode().Perm())
	}
	return &FileNonceStore{dir: abs, retention: retention}, nil
}

// Consume records a nonce once.
func (s *FileNonceStore) Consume(nonce string, now time.Time) error {
	if s == nil {
		return errors.New("chat: nonce store is required")
	}
	if !validNonce(nonce) {
		return fmt.Errorf("%w: the action nonce is missing or malformed", ErrMalformedAction)
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	s.prune(now)
	path := filepath.Join(s.dir, nonceFileName(nonce))
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if errors.Is(err, os.ErrExist) {
		return ErrActionReplay
	}
	if err != nil {
		return fmt.Errorf("chat: record nonce: %w", err)
	}
	if _, err := fmt.Fprintf(file, "%s\n", now.UTC().Format(time.RFC3339Nano)); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return fmt.Errorf("chat: record nonce: %w", err)
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return fmt.Errorf("chat: record nonce: %w", err)
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(path)
		return fmt.Errorf("chat: record nonce: %w", err)
	}
	return nil
}

// prune removes markers older than the retention window at most once a minute,
// so replay protection does not grow without bound.
func (s *FileNonceStore) prune(now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.lastPrune.IsZero() && now.Sub(s.lastPrune) < time.Minute {
		return
	}
	s.lastPrune = now
	// File modification times are wall-clock metadata, so stale markers are
	// aged against the wall clock rather than an injected decision clock.
	wall := time.Now().UTC()
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".nonce") {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			continue
		}
		if wall.Sub(info.ModTime()) > s.retention {
			_ = os.Remove(filepath.Join(s.dir, entry.Name()))
		}
	}
}

// nonceFileName hashes the nonce so an untrusted value can never select a path.
func nonceFileName(nonce string) string {
	sum := sha256.Sum256([]byte(nonce))
	return hex.EncodeToString(sum[:]) + ".nonce"
}

// randomNonce returns a 128-bit random nonce.
func randomNonce() (string, error) {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf[:]), nil
}

// validNonce rejects an empty, oversized or control-bearing nonce.
func validNonce(nonce string) bool {
	if nonce == "" || nonce != strings.TrimSpace(nonce) || len(nonce) > maxNonceBytes {
		return false
	}
	return !strings.ContainsAny(nonce, "\x00\r\n\t ")
}

// validateOptionalBindingValue checks an optional binding field.
func validateOptionalBindingValue(field, value string) error {
	if value == "" {
		return nil
	}
	if value != strings.TrimSpace(value) {
		return fmt.Errorf("%s must not have leading or trailing whitespace", field)
	}
	if len(value) > maxBindingBytes {
		return fmt.Errorf("%s exceeds %d bytes", field, maxBindingBytes)
	}
	if containsControl(value) {
		return fmt.Errorf("%s must not contain control characters", field)
	}
	return nil
}

// validateRequiredBindingValue checks a required binding field.
func validateRequiredBindingValue(field, value string) error {
	if strings.TrimSpace(value) == "" {
		return fmt.Errorf("%s is required", field)
	}
	return validateOptionalBindingValue(field, value)
}

// containsControl reports whether value carries an ASCII control character.
func containsControl(value string) bool {
	for _, c := range value {
		if c < 0x20 || c == 0x7f {
			return true
		}
	}
	return false
}
