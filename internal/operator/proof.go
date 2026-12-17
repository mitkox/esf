package operator

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/mitkox/esf/internal/factory"
)

const (
	proofRequestMaxBytes = 64 << 10
	proofConnTimeout     = 10 * time.Second
	proofNonceMaxEntries = 4096
	proofServeLimit      = 64
)

var (
	proofNoncePattern   = regexp.MustCompile(`^[0-9a-f]{32}$`)
	proofSubjectPattern = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
)

// proofRequest is the exact wire request the coordinator sends. Field order
// and types match the coordinator's canonical encoding so re-encoding the
// parsed request must reproduce the received bytes byte for byte.
type proofRequest struct {
	Version  string            `json:"version"`
	Nonce    string            `json:"nonce"`
	Deadline time.Time         `json:"deadline"`
	Project  string            `json:"project"`
	Order    string            `json:"order"`
	Subject  string            `json:"subject"`
	User     string            `json:"user"`
	Role     string            `json:"role"`
	Tenant   string            `json:"tenant"`
	Teams    string            `json:"teams"`
	GitHub   string            `json:"github"`
	Evidence map[string]string `json:"evidence"`
}

// ProofService is the independent local proof service. It holds the dedicated
// proof private key and a read-only V2 journal reader, checks every request
// against current journal and policy state, and returns either one raw Ed25519
// signature over the allow domain or nothing. It never opens a writer desk.
type ProofService struct {
	cfg          *ProofConfig
	now          func() time.Time
	log          *slog.Logger
	peerResolver peerResolverFunc

	mu     sync.Mutex
	nonces map[string]time.Time

	connMu sync.Mutex
	conns  map[net.Conn]struct{}
}

// NewProofService validates loaded configuration and builds one proof service
// runtime. It does not open a listener until Serve or ServeReady is called.
func NewProofService(cfg *ProofConfig) (*ProofService, error) {
	if cfg == nil || !cfg.loaded || len(cfg.proofKey) != ed25519.PrivateKeySize || cfg.reader.Project == "" {
		return nil, errors.New("proof service configuration is not loaded")
	}
	return &ProofService{
		cfg:          cfg,
		now:          time.Now,
		log:          slog.New(slog.DiscardHandler),
		peerResolver: resolvePeerIdentity,
		nonces:       map[string]time.Time{},
		conns:        map[net.Conn]struct{}{},
	}, nil
}

// Serve runs the proof service until the context is cancelled.
func (s *ProofService) Serve(ctx context.Context) error {
	return s.ServeReady(ctx, nil)
}

// ServeReady runs the proof service until the context is cancelled. ready,
// when non-nil, runs after the private socket is bound. The socket is owned by
// the service user and restricted to that same euid; an insecure socket
// directory or socket mode fails closed before any request is read.
func (s *ProofService) ServeReady(ctx context.Context, ready func(socketPath string)) error {
	if s == nil || s.cfg == nil || !s.cfg.loaded {
		return errors.New("proof service is not configured")
	}
	socket := s.cfg.Socket
	if err := validateProofSocketPath(socket); err != nil {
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
		return errors.New("proof socket is not private")
	}
	if ready != nil {
		ready(socket)
	}
	s.log.Info("proof service: listening", "socket", socket)
	stop := context.AfterFunc(ctx, func() { _ = listener.Close() })
	defer stop()
	var pending sync.WaitGroup
	limit := make(chan struct{}, proofServeLimit)
	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				s.closeConns()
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
		s.trackConn(conn)
		pending.Add(1)
		go func() {
			defer pending.Done()
			defer func() { <-limit }()
			defer s.untrackConn(conn)
			s.handleConn(conn)
		}()
	}
}

func (s *ProofService) trackConn(conn net.Conn) {
	s.connMu.Lock()
	s.conns[conn] = struct{}{}
	s.connMu.Unlock()
}

func (s *ProofService) untrackConn(conn net.Conn) {
	s.connMu.Lock()
	delete(s.conns, conn)
	s.connMu.Unlock()
}

func (s *ProofService) closeConns() {
	s.connMu.Lock()
	for conn := range s.conns {
		_ = conn.Close()
	}
	s.connMu.Unlock()
}

// refuse logs only a stable reason class. Request bytes, people, evidence
// names, digests and keys are never logged.
func (s *ProofService) refuse(reason string) {
	if s.log != nil {
		s.log.Info("proof service: refused", "reason", reason)
	}
}

func (s *ProofService) handleConn(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(proofConnTimeout))
	peer, err := s.peerResolver(conn)
	if err != nil || peer.UID != uint32(os.Geteuid()) {
		s.refuse("peer")
		return
	}
	line, err := readProofLine(conn)
	if err != nil {
		s.refuse("malformed")
		return
	}
	raw := line[:len(line)-1]
	if len(raw) == 0 || bytes.ContainsAny(raw, "\r\n") {
		s.refuse("malformed")
		return
	}
	req, err := decodeProofRequest(raw)
	if err != nil {
		s.refuse("malformed")
		return
	}
	now := s.now().UTC()
	if err = validateProofRequestShape(req, now); err != nil {
		s.refuse("invalid")
		return
	}
	// Reload the policy and journal for every request so a revoked person,
	// role, key or unavailable journal takes effect on the next call.
	desk, err := factory.OpenV2ProofDesk(s.cfg.reader)
	if err != nil {
		s.refuse("unavailable")
		return
	}
	policy := desk.Policy()
	if err = policy.ValidateDedicatedProofPolicy(); err != nil {
		s.refuse("policy")
		return
	}
	proofKey, err := policy.Approvals.ProofVerificationKey(policy.ReadPublicKey)
	if err != nil {
		s.refuse("policy")
		return
	}
	public, ok := s.cfg.proofKey.Public().(ed25519.PublicKey)
	if !ok || !proofKey.Equal(public) {
		s.refuse("policy")
		return
	}
	if err = desk.CheckV2ProofAccess(factory.V2ProofCheck{
		Project: req.Project, Order: req.Order, Subject: req.Subject,
		User: req.User, Role: req.Role, Tenant: req.Tenant,
		Teams: req.Teams, GitHub: req.GitHub, Evidence: req.Evidence,
	}); err != nil {
		s.refuse("access")
		return
	}
	if !s.reserveNonce(req, now) {
		s.refuse("replay")
		return
	}
	signature := ed25519.Sign(s.cfg.proofKey, append([]byte(factory.OrderProofAllowDomain), raw...))
	if _, err = conn.Write(signature); err != nil {
		return
	}
}

func readProofLine(conn net.Conn) ([]byte, error) {
	reader := bufio.NewReaderSize(io.LimitReader(conn, proofRequestMaxBytes+1), 4096)
	line, err := reader.ReadBytes('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if len(line) == 0 || line[len(line)-1] != '\n' || len(line) > proofRequestMaxBytes {
		return nil, errors.New("proof request needs one bounded terminated line")
	}
	return line, nil
}

func decodeProofRequest(raw []byte) (proofRequest, error) {
	var req proofRequest
	if len(raw) == 0 || len(raw) > proofRequestMaxBytes {
		return req, errors.New("proof request is empty or too large")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&req); err != nil {
		return proofRequest{}, err
	}
	if decoder.Decode(new(any)) != io.EOF {
		return proofRequest{}, errors.New("proof request has trailing data")
	}
	// The coordinator always sends the canonical UTC encoding. Re-encoding
	// with a normalized UTC deadline must reproduce the exact received bytes;
	// whitespace, field reordering, duplicate keys or altered bytes fail.
	normalized := req
	normalized.Deadline = req.Deadline.UTC()
	canonical, err := json.Marshal(normalized)
	if err != nil || !bytes.Equal(canonical, raw) {
		return proofRequest{}, errors.New("proof request is not canonical")
	}
	return req, nil
}

func validateProofRequestShape(req proofRequest, now time.Time) error {
	if req.Version != factory.OrderProofVersion {
		return errors.New("unsupported proof request version")
	}
	if !proofNoncePattern.MatchString(req.Nonce) {
		return errors.New("invalid proof request nonce")
	}
	if req.Deadline.IsZero() || !now.Before(req.Deadline) || req.Deadline.Sub(now) > 5*time.Second {
		return errors.New("proof request deadline is invalid")
	}
	if !gatewayProjectPattern.MatchString(req.Project) || !gatewayOrderIDPattern.MatchString(req.Order) {
		return errors.New("invalid proof request target")
	}
	if !proofSubjectPattern.MatchString(req.Subject) {
		return errors.New("invalid proof request subject")
	}
	if !validPerson(req.User) || !validProofRole(req.Role) {
		return errors.New("invalid proof request person or role")
	}
	if strings.TrimSpace(req.Tenant) != req.Tenant || len(req.Tenant) > 256 ||
		strings.TrimSpace(req.Teams) != req.Teams || len(req.Teams) > 256 ||
		strings.TrimSpace(req.GitHub) != req.GitHub || len(req.GitHub) > 256 {
		return errors.New("invalid proof request identity")
	}
	if len(req.Evidence) == 0 || len(req.Evidence) > 32 {
		return errors.New("invalid proof evidence")
	}
	for name, digest := range req.Evidence {
		if !gatewayArtifactName.MatchString(name) || !gatewayDigestPattern.MatchString(digest) {
			return errors.New("invalid proof evidence entry")
		}
	}
	return nil
}

func validProofRole(role string) bool {
	if role == "" || strings.TrimSpace(role) != role || len(role) > 128 {
		return false
	}
	for _, r := range role {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

// reserveNonce records one successful request nonce and refuses a replay while
// the original request could still be valid. The table stays bounded so a
// flood cannot exhaust memory.
func (s *ProofService) reserveNonce(req proofRequest, now time.Time) bool {
	key := req.Project + "\x00" + req.Order + "\x00" + req.Nonce
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.nonces == nil {
		s.nonces = map[string]time.Time{}
	}
	for nonce, deadline := range s.nonces {
		if !now.Before(deadline) {
			delete(s.nonces, nonce)
		}
	}
	if _, duplicate := s.nonces[key]; duplicate {
		return false
	}
	if len(s.nonces) >= proofNonceMaxEntries {
		return false
	}
	s.nonces[key] = req.Deadline
	return true
}
