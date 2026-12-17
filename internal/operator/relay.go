package operator

// Lab trial relay service (KTD11). It serves only allowlisted, authenticated
// guest/viewer channels (TLS on every non-loopback listener), verifies
// coordinator-signed control frames, and calls the coordinator's private
// Check/control RPC at authorization, guest/viewer attachment, renewal and
// every forwarded frame. It reads no journal, holds no gateway key and keeps
// no candidate evidence.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/mitkox/esf/internal/evidence"
	"github.com/mitkox/esf/internal/factory"
	"github.com/mitkox/esf/internal/secretfile"
)

const (
	relayConfigMaxBytes   = 256 << 10
	relayCheckTimeout     = 5 * time.Second
	relayMaxCheckSeconds  = 60
	relayControlReconnect = 250 * time.Millisecond
)

var relayProjectPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,95}$`)

// RelayConfig is the owner-only lab trial relay configuration.
type RelayConfig struct {
	Project                  string                `json:"project"`
	ListenAddress            string                `json:"listen_address"`
	TLSCertFile              string                `json:"tls_cert_file,omitempty"`
	TLSKeyFile               string                `json:"tls_key_file,omitempty"`
	AllowedRelays            []string              `json:"allowed_relays"`
	AllowedOrigins           []string              `json:"allowed_origins"`
	CoordinatorTrialSocket   string                `json:"coordinator_trial_socket"`
	CoordinatorPublicKeyFile string                `json:"coordinator_public_key_file"`
	Limits                   factory.V2TrialLimits `json:"limits,omitempty"`
	CheckTimeoutSeconds      int                   `json:"check_timeout_seconds,omitempty"`

	loaded    bool
	tlsConfig *tls.Config
	pub       ed25519.PublicKey
	timeout   time.Duration
}

// LoadRelayConfig reads and validates one owner-only relay config and the
// files it names: coordinator public key and optional TLS certificate/key.
func LoadRelayConfig(path string) (*RelayConfig, error) {
	if strings.TrimSpace(path) == "" || strings.TrimSpace(path) != path {
		return nil, errors.New("trial relay config path is required")
	}
	raw, err := secretfile.Read(path, relayConfigMaxBytes)
	if err != nil {
		return nil, fmt.Errorf("trial relay config: %w", err)
	}
	var cfg RelayConfig
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err = decoder.Decode(&cfg); err != nil {
		return nil, errors.New("trial relay config is malformed or has unknown fields")
	}
	if decoder.Decode(new(any)) != io.EOF {
		return nil, errors.New("trial relay config has trailing data")
	}
	if err = cfg.validate(); err != nil {
		return nil, fmt.Errorf("trial relay config: %w", err)
	}
	return &cfg, nil
}

func (c *RelayConfig) validate() error {
	if c == nil || !relayProjectPattern.MatchString(c.Project) {
		return errors.New("trial relay needs a valid project")
	}
	host, port, err := net.SplitHostPort(c.ListenAddress)
	if err != nil || strings.TrimSpace(host) != host || host == "" || len(c.ListenAddress) > 512 ||
		strings.ContainsAny(c.ListenAddress, "\x00\r\n") {
		return errors.New("trial relay listen_address must be host:port")
	}
	if port != "0" {
		if p, convErr := net.LookupPort("tcp", port); convErr != nil || p < 1 || p > 65535 {
			return errors.New("trial relay listen port is invalid")
		}
	}
	loopback := isLoopbackHost(host)
	if (c.TLSCertFile == "") != (c.TLSKeyFile == "") {
		return errors.New("trial relay TLS certificate and key must both be configured")
	}
	if c.TLSCertFile != "" {
		certPEM, certErr := secretfile.Read(c.TLSCertFile, 1<<20)
		keyPEM, keyErr := secretfile.Read(c.TLSKeyFile, 1<<20)
		if certErr != nil || keyErr != nil {
			return errors.New("trial relay TLS certificate or key is unreadable or not owner-only")
		}
		cert, pairErr := tls.X509KeyPair(certPEM, keyPEM)
		if pairErr != nil {
			return errors.New("trial relay TLS certificate/key is invalid")
		}
		c.tlsConfig = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}
	} else if !loopback {
		return errors.New("trial relay non-loopback listener requires TLS; plaintext remote channels are refused")
	}
	if len(c.AllowedRelays) == 0 || len(c.AllowedRelays) > 64 {
		return errors.New("trial relay needs a bounded allowlist of relay endpoints")
	}
	seenRelay := map[string]bool{}
	for _, relay := range c.AllowedRelays {
		if err = factory.ValidateV2TrialRelayAddress(relay); err != nil || strings.TrimSpace(relay) != relay {
			return fmt.Errorf("trial relay allowlisted relay %q is invalid", relay)
		}
		if seenRelay[relay] {
			return errors.New("trial relay allowlist repeats a relay endpoint")
		}
		seenRelay[relay] = true
	}
	if len(c.AllowedOrigins) == 0 || len(c.AllowedOrigins) > 64 {
		return errors.New("trial relay needs a bounded allowlist of viewer origins")
	}
	seenOrigin := map[string]bool{}
	for _, origin := range c.AllowedOrigins {
		if err = factory.ValidateV2TrialOrigin(origin); err != nil || strings.TrimSpace(origin) != origin {
			return fmt.Errorf("trial relay allowlisted origin %q is invalid", origin)
		}
		if seenOrigin[origin] {
			return errors.New("trial relay allowlist repeats a viewer origin")
		}
		seenOrigin[origin] = true
	}
	if err = validateRelayPrivateSocket(c.CoordinatorTrialSocket); err != nil {
		return err
	}
	if strings.TrimSpace(c.CoordinatorPublicKeyFile) == "" || strings.TrimSpace(c.CoordinatorPublicKeyFile) != c.CoordinatorPublicKeyFile {
		return errors.New("trial relay needs the coordinator public key file")
	}
	if info, statErr := os.Lstat(c.CoordinatorPublicKeyFile); statErr != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return errors.New("trial relay coordinator public key file must be an owner-only regular file")
	}
	keys, err := evidence.LoadPublicKeys(c.CoordinatorPublicKeyFile)
	if err != nil || len(keys) != 1 || len(keys[0]) != ed25519.PublicKeySize {
		return errors.New("trial relay coordinator public key is unreadable or invalid")
	}
	c.pub = ed25519.PublicKey(append([]byte(nil), keys[0]...))
	if c.Limits == (factory.V2TrialLimits{}) {
		c.Limits = defaultRelayLimits()
	}
	if err = factory.ValidateV2TrialLimits(c.Limits); err != nil {
		return fmt.Errorf("trial relay limits: %w", err)
	}
	if c.CheckTimeoutSeconds == 0 {
		c.CheckTimeoutSeconds = int(relayCheckTimeout / time.Second)
	}
	if c.CheckTimeoutSeconds < 1 || c.CheckTimeoutSeconds > relayMaxCheckSeconds {
		return errors.New("trial relay check_timeout_seconds is outside the allowed range")
	}
	c.timeout = time.Duration(c.CheckTimeoutSeconds) * time.Second
	c.loaded = true
	return nil
}

func validateRelayPrivateSocket(socket string) error {
	if socket == "" || !filepath.IsAbs(socket) || filepath.Clean(socket) != socket || len(socket) > 4096 ||
		strings.ContainsAny(socket, "\x00\r\n") {
		return errors.New("trial relay coordinator_trial_socket must be an absolute canonical private path")
	}
	dir := filepath.Dir(socket)
	real, err := filepath.EvalSymlinks(dir)
	if err != nil || real != dir {
		return errors.New("trial relay coordinator_trial_socket needs a canonical directory")
	}
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return errors.New("trial relay coordinator_trial_socket needs a private directory")
	}
	return nil
}

func defaultRelayLimits() factory.V2TrialLimits {
	// Keep these bounds aligned with the coordinator's default trial protocol
	// limits; the lab config may lower but not widen them.
	return factory.V2TrialLimits{
		MaxFrameBytes: 64 << 10, MaxExportBytes: 64 << 10, MaxInputBytes: 64,
		MaxFramesPerSecond: 240, MaxBytesPerSecond: 2 << 20,
		MaxWidth: 1920, MaxHeight: 1080, MaxSessions: 16,
	}
}

// RelayService is the running host relay.
type RelayService struct {
	cfg      *RelayConfig
	relay    *factory.V2TrialRelay
	client   *factory.V2TrialClient
	listener net.Listener
	mu       sync.Mutex
	conns    map[net.Conn]struct{}
}

// NewRelayService builds the factory relay with coordinator check callbacks
// and a signed-control requirement before any listener opens.
func NewRelayService(cfg *RelayConfig) (*RelayService, error) {
	if cfg == nil || !cfg.loaded || len(cfg.pub) != ed25519.PublicKeySize {
		return nil, errors.New("trial relay service requires a validated configuration")
	}
	client, err := factory.NewV2TrialClient(cfg.CoordinatorTrialSocket)
	if err != nil {
		return nil, err
	}
	service := &RelayService{cfg: cfg, client: client, conns: map[net.Conn]struct{}{}}
	checkStage := func(ctx context.Context, grant factory.V2TrialGrant, stage string) error {
		return service.check(ctx, grant, stage, "")
	}
	checkGuest := func(ctx context.Context, grant factory.V2TrialGrant, guest string) error {
		return service.check(ctx, grant, "guest", guest)
	}
	attachGuest := func(parent context.Context, grant factory.V2TrialGrant, guest string) error {
		if service.client == nil || parent == nil || parent.Err() != nil {
			return errors.New("trial relay coordinator attach is unavailable")
		}
		timeout := service.cfg.timeout
		if timeout <= 0 {
			timeout = relayCheckTimeout
		}
		ctx, cancel := context.WithTimeout(parent, timeout)
		defer cancel()
		_, err := service.client.Attach(ctx, grant.Order, grant.Session, guest)
		return err
	}
	relay, err := factory.NewV2TrialRelay(factory.V2TrialRelayConfig{
		PublicKey: cfg.pub, AllowedRelays: append([]string(nil), cfg.AllowedRelays...),
		AllowedOrigins: append([]string(nil), cfg.AllowedOrigins...), Limits: cfg.Limits,
		AttachGuest: attachGuest, CheckStage: checkStage, CheckGuest: checkGuest, RequireSignedControl: true,
	})
	if err != nil {
		return nil, err
	}
	service.relay = relay
	return service, nil
}

func (s *RelayService) check(parent context.Context, grant factory.V2TrialGrant, stage, guest string) error {
	if s == nil || s.client == nil || parent == nil || parent.Err() != nil {
		return errors.New("trial relay coordinator check is unavailable")
	}
	timeout := s.cfg.timeout
	if timeout <= 0 {
		timeout = relayCheckTimeout
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	if err := s.client.Check(ctx, grant, stage, guest); err != nil {
		return err
	}
	return nil
}

// Address returns the bound listen address once ServeReady has started.
func (s *RelayService) Address() string {
	if s == nil || s.listener == nil {
		return ""
	}
	return s.listener.Addr().String()
}

// Serve binds the configured listener and runs until ctx ends.
func (s *RelayService) Serve(ctx context.Context) error {
	return s.ServeReady(ctx, nil)
}

// ServeReady is Serve with the bound address callback for CLI and tests.
func (s *RelayService) ServeReady(ctx context.Context, ready func(address string)) error {
	if s == nil || s.cfg == nil || s.relay == nil || s.client == nil {
		return errors.New("trial relay service is not configured")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	listener, err := net.Listen("tcp", s.cfg.ListenAddress)
	if err != nil {
		return err
	}
	s.listener = listener
	s.controlLoop(ctx)
	if ready != nil {
		ready(listener.Addr().String())
	}
	stop := context.AfterFunc(ctx, func() { _ = listener.Close() })
	defer stop()
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				s.closeConns()
				return nil
			}
			return err
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer conn.Close()
			s.mu.Lock()
			s.conns[conn] = struct{}{}
			s.mu.Unlock()
			defer func() {
				s.mu.Lock()
				delete(s.conns, conn)
				s.mu.Unlock()
			}()
			_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
			if s.cfg.tlsConfig != nil {
				tlsConn := tls.Server(conn, s.cfg.tlsConfig.Clone())
				if err = tlsConn.HandshakeContext(ctx); err != nil {
					return
				}
				conn = tlsConn
			}
			_ = conn.SetDeadline(time.Time{})
			_ = s.relay.ServeConnection(ctx, conn)
		}()
	}
}

func (s *RelayService) controlLoop(ctx context.Context) {
	go func() {
		for ctx.Err() == nil {
			err := s.client.SubscribeRelay(ctx, func(frame factory.V2TrialControlFrame) error {
				if applyErr := s.relay.ApplyControlFrame(ctx, frame); applyErr != nil {
					return applyErr
				}
				return nil
			})
			if ctx.Err() != nil {
				return
			}
			_ = err
			select {
			case <-ctx.Done():
				return
			case <-time.After(relayControlReconnect):
			}
		}
	}()
}

func (s *RelayService) closeConns() {
	s.mu.Lock()
	conns := make([]net.Conn, 0, len(s.conns))
	for conn := range s.conns {
		conns = append(conns, conn)
	}
	s.mu.Unlock()
	for _, conn := range conns {
		_ = conn.Close()
	}
}

// String redacts private paths from a RelayConfig formatted by accident.
func (c RelayConfig) String() string {
	return "operator.RelayConfig{project=" + c.Project + "}"
}
