package operator

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mitkox/esf/internal/chat"
	"github.com/mitkox/esf/internal/factory"
)

const (
	ordersPath = "/api/v1/console/orders"

	orderIdentityHeader   = "X-ESF-Order-Identity"
	orderHeadHeader       = "X-ESF-Order-Head"
	orderProjectionHeader = "X-ESF-Order-Projection"
	orderSubjectHeader    = "X-ESF-Order-Subject"

	maxConsoleIndexBytes  int64 = 8 << 20
	maxConsoleDetailBytes int64 = 32 << 20
	maxConsoleIndexPages        = 32
)

var (
	errConsoleUnavailable = errors.New("console is unavailable")
	errOrderReadDenied    = errors.New("order read is denied")
	errStaleDetail        = errors.New("detail head is stale")
)

// Gateway is the running local operator gateway service.
type Gateway struct {
	cfg        *Config
	now        func() time.Time
	log        *slog.Logger
	httpClient *http.Client

	mu         sync.Mutex
	bootstraps map[string]pendingBootstrap
	sessions   map[string]browserSession
	closed     bool

	peerMu       sync.RWMutex
	peerResolver peerResolverFunc

	actionMu    sync.Mutex
	actionCache map[string]cachedOperatorAction

	addrMu   sync.RWMutex
	httpAddr string

	connMu sync.Mutex
	conns  map[net.Conn]struct{}

	trialMu      sync.Mutex
	trialViewers map[string]*trialViewerState
}

// GatewayPublicKeys exposes the public verification keys for the coordinator's
// pinned keyring. Private keys never leave the gateway.
type GatewayPublicKeys struct {
	Intake   ed25519.PublicKey
	Decision ed25519.PublicKey
	Read     ed25519.PublicKey
}

type cachedOperatorAction struct {
	semantic string
	action   factory.V2GatewayAction
	expires  time.Time
}

// NewGateway validates loaded configuration and builds one gateway runtime. It
// does not open listeners until Serve is called.
func NewGateway(cfg *Config) (*Gateway, error) {
	return NewGatewayWithPeerResolver(cfg, nil)
}

// PeerResolver resolves the kernel-attested identity of one Unix socket peer.
type PeerResolver func(net.Conn) (PeerIdentity, error)

// NewGatewayWithPeerResolver builds one gateway runtime with an explicit peer
// resolver. Production callers use NewGateway, which resolves kernel
// SO_PEERCRED credentials; tests inject distinct peer identities here to
// exercise per-principal authentication without sharing one OS account.
func NewGatewayWithPeerResolver(cfg *Config, resolver PeerResolver) (*Gateway, error) {
	if cfg == nil || !cfg.loaded {
		return nil, errors.New("operator gateway configuration is not loaded")
	}
	if !gatewayProjectPattern.MatchString(cfg.Project) || cfg.consoleURL == nil ||
		len(cfg.intakeKey) != ed25519.PrivateKeySize || len(cfg.decisionKey) != ed25519.PrivateKeySize ||
		len(cfg.readKey) != ed25519.PrivateKeySize || cfg.registry.byUID == nil {
		return nil, errors.New("operator gateway configuration is incomplete")
	}
	transport := &http.Transport{
		// Never route the console bearer through an environment HTTP proxy.
		Proxy: nil,
		DialContext: (&net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ResponseHeaderTimeout: 15 * time.Second,
		IdleConnTimeout:       30 * time.Second,
		MaxIdleConns:          8,
		MaxIdleConnsPerHost:   4,
	}
	resolve := resolver
	if resolve == nil {
		resolve = resolvePeerIdentity
	}
	return &Gateway{
		cfg:          cfg,
		now:          time.Now,
		log:          slog.New(slog.DiscardHandler),
		peerResolver: peerResolverFunc(resolve),
		httpClient: &http.Client{
			Transport: transport,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				// A redirect must never carry the console bearer to another host.
				return http.ErrUseLastResponse
			},
		},
		bootstraps:  map[string]pendingBootstrap{},
		sessions:    map[string]browserSession{},
		actionCache: map[string]cachedOperatorAction{},
		conns:       map[net.Conn]struct{}{},
	}, nil
}

// PublicKeys returns clones of the gateway's public signing keys.
func (g *Gateway) PublicKeys() GatewayPublicKeys {
	return GatewayPublicKeys{
		Intake:   ed25519.PublicKey(bytes.Clone(g.cfg.intakeKey.Public().(ed25519.PublicKey))),
		Decision: ed25519.PublicKey(bytes.Clone(g.cfg.decisionKey.Public().(ed25519.PublicKey))),
		Read:     ed25519.PublicKey(bytes.Clone(g.cfg.readKey.Public().(ed25519.PublicKey))),
	}
}

// SignIntake seals one request or contribution envelope with the gateway's
// intake key. The coordinator verifies it with the purpose-pinned public key.
func (g *Gateway) SignIntake(in *chat.OrderIntake) error {
	if g == nil || in == nil {
		return errors.New("operator gateway intake envelope is missing")
	}
	if in.Version != chat.OrderIntakeVersion {
		return errors.New("operator gateway intake envelope version is unsupported")
	}
	switch in.Purpose {
	case chat.OrderPurposeRequest, chat.OrderPurposeContribute:
	default:
		return chat.ErrWrongPurpose
	}
	if in.Project != g.cfg.Project {
		return chat.ErrWrongProject
	}
	return chat.SignOrderIntake(in, g.cfg.intakeKey)
}

// SignReadAssertion seals one short-lived V2 read assertion with the read key.
// A command cannot be signed as a read assertion and a read cannot be signed as
// a command.
func (g *Gateway) SignReadAssertion(a *chat.OrderReadAssertion) error {
	if g == nil || a == nil {
		return errors.New("operator gateway read assertion is missing")
	}
	if a.Version != chat.OrderReadVersion {
		return errors.New("operator gateway read assertion version is unsupported")
	}
	if a.Purpose != chat.OrderPurposeInspect {
		return chat.ErrWrongPurpose
	}
	if a.Project != g.cfg.Project {
		return chat.ErrWrongProject
	}
	return chat.SignOrderReadAssertion(a, g.cfg.readKey)
}

// SignDecisionEvent signs the gateway-observed human response to one
// coordinator-signed V2 decision challenge. The gateway never signs challenges.
func (g *Gateway) SignDecisionEvent(ev *chat.V2DecisionEvent) error {
	if g == nil || ev == nil {
		return errors.New("operator gateway decision response is missing")
	}
	if ev.Challenge.Version != chat.OrderDecisionV2Version || ev.Challenge.Signature == "" ||
		ev.Challenge.Binding.Version != chat.OrderDecisionV2Version {
		return errors.New("V2 decision response needs a coordinator-signed challenge")
	}
	if ev.Challenge.Binding.Project != g.cfg.Project {
		return chat.ErrWrongProject
	}
	if ev.AccountType != chat.AccountTypeUser {
		return chat.ErrNonHumanActor
	}
	payload, err := chat.V2DecisionEventPayload(*ev)
	if err != nil {
		return err
	}
	ev.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(g.cfg.decisionKey, payload))
	return nil
}

// ConsoleReadAssertion is the exact input to one gateway-signed console read.
// Path must be the escaped console order detail or artifact path.
type ConsoleReadAssertion struct {
	User       string
	Role       string
	Path       string
	Head       string
	Projection string
	Subject    string
}

// consoleOrderIdentity mirrors the console's v2OrderIdentity wire object. The
// field order is part of the canonical signed bytes and must stay identical to
// internal/console/order_access.go.
type consoleOrderIdentity struct {
	Audience   string `json:"aud"`
	Expires    int64  `json:"exp"`
	Issued     int64  `json:"iat"`
	Method     string `json:"method"`
	Path       string `json:"path"`
	Project    string `json:"project"`
	Role       string `json:"role"`
	User       string `json:"user"`
	Head       string `json:"head"`
	Projection string `json:"projection,omitempty"`
	Subject    string `json:"subject,omitempty"`
}

// SignConsoleRead signs one exact console read assertion with the read key.
// The result is the X-ESF-Order-Identity header value; callers also send the
// exact head, projection and subject headers that agree with the signed bytes.
func (g *Gateway) SignConsoleRead(in ConsoleReadAssertion) (string, error) {
	if g == nil || g.cfg == nil || !g.cfg.loaded {
		return "", errors.New("operator gateway is not configured")
	}
	route, ok := parseConsoleOrdersPath(in.Path)
	if !ok || route.kind == consoleRouteIndex {
		return "", errors.New("console read assertion needs an order detail or artifact path")
	}
	if !validPerson(in.User) || !validReadRole(in.Role) || !gatewayHeadPattern.MatchString(in.Head) {
		return "", errors.New("console read assertion fields are invalid")
	}
	if route.kind == consoleRouteDetail {
		if in.Projection != "" || in.Subject != "" {
			return "", errors.New("a detail assertion carries no projection or subject")
		}
	} else {
		if !gatewayDigestPattern.MatchString(in.Projection) {
			return "", errors.New("an artifact assertion needs a projection digest")
		}
		if in.Subject != "" && !gatewayDigestPattern.MatchString(in.Subject) {
			return "", errors.New("an artifact subject is invalid")
		}
	}
	now := g.now().Unix()
	lifetime := int64(gatewayReadLifetime / time.Second)
	if lifetime <= 0 || lifetime > int64(gatewayReadMaxLifetime/time.Second) {
		return "", errors.New("gateway read lifetime is invalid")
	}
	identity := consoleOrderIdentity{
		Audience: factory.V2ReadAudience, Expires: now + lifetime, Issued: now,
		Method: http.MethodGet, Path: in.Path, Project: g.cfg.Project, Role: in.Role,
		User: in.User, Head: in.Head, Projection: in.Projection, Subject: in.Subject,
	}
	raw, err := json.Marshal(identity)
	if err != nil {
		return "", err
	}
	signature := ed25519.Sign(g.cfg.readKey, append([]byte(factory.V2ReadAudience+"\n"), raw...))
	return base64.RawURLEncoding.EncodeToString(raw) + "." + base64.RawURLEncoding.EncodeToString(signature), nil
}

// HTTPAddress returns the bound browser listener address once Serve has
// started it. It is empty before startup and after shutdown.
func (g *Gateway) HTTPAddress() string {
	g.addrMu.RLock()
	defer g.addrMu.RUnlock()
	return g.httpAddr
}

// Serve runs the gateway until the context is cancelled and cleanly removes
// the operator socket.
func (g *Gateway) Serve(ctx context.Context) error {
	return g.ServeReady(ctx, nil)
}

// ServeReady runs the gateway until the context is cancelled. ready, when
// non-nil, runs after both listeners are bound so callers and tests can observe
// the actual addresses.
func (g *Gateway) ServeReady(ctx context.Context, ready func(browserAddress, socketPath string)) error {
	if g == nil || g.cfg == nil || !g.cfg.loaded {
		return errors.New("operator gateway is not configured")
	}
	socket := g.cfg.Socket
	if err := validateOperatorSocketPath(socket); err != nil {
		return err
	}
	operatorLn, err := net.Listen("unix", socket)
	if err != nil {
		return err
	}
	defer func() {
		_ = operatorLn.Close()
		_ = os.Remove(socket)
	}()
	if err = os.Chmod(socket, 0660); err != nil {
		return err
	}
	if err = os.Chown(socket, -1, int(g.cfg.OperatorGID)); err != nil {
		return errors.New("operator socket cannot be assigned to the operator group")
	}
	info, err := os.Lstat(socket)
	if err != nil || info.Mode()&os.ModeSocket == 0 || info.Mode().Perm()&0007 != 0 {
		return errors.New("operator socket is not private")
	}
	browserLn, err := net.Listen("tcp", g.cfg.ListenAddress)
	if err != nil {
		return err
	}
	if g.cfg.tlsConfig != nil {
		browserLn = tls.NewListener(browserLn, g.cfg.tlsConfig.Clone())
	}
	g.addrMu.Lock()
	g.httpAddr = browserLn.Addr().String()
	g.addrMu.Unlock()
	server := &http.Server{
		Handler:           g.handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    16384,
	}
	if ready != nil {
		ready(g.httpAddr, socket)
	}
	g.log.Info("operator gateway: listening", "browser", g.httpAddr, "socket", socket)

	opCtx, stopOperator := context.WithCancel(ctx)
	defer stopOperator()
	httpErr := make(chan error, 1)
	go func() { httpErr <- server.Serve(browserLn) }()
	opErr := make(chan error, 1)
	go func() { opErr <- g.serveOperator(opCtx, operatorLn) }()

	var result error
	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		if shutdownErr := server.Shutdown(shutdownCtx); shutdownErr != nil {
			_ = server.Close()
		}
		cancel()
		stopOperator()
		_ = operatorLn.Close()
		g.closeActiveConns()
		g.mu.Lock()
		g.closed = true
		g.mu.Unlock()
		opRes := <-opErr
		httpRes := <-httpErr
		if opRes != nil {
			result = opRes
		}
		if httpRes != nil && !errors.Is(httpRes, http.ErrServerClosed) && !errors.Is(httpRes, net.ErrClosed) {
			result = httpRes
		}
	case err := <-httpErr:
		stopOperator()
		_ = operatorLn.Close()
		g.closeActiveConns()
		g.mu.Lock()
		g.closed = true
		g.mu.Unlock()
		<-opErr
		if err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
			result = err
		} else {
			result = errors.New("operator gateway browser listener stopped unexpectedly")
		}
	case err := <-opErr:
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		if shutdownErr := server.Shutdown(shutdownCtx); shutdownErr != nil {
			_ = server.Close()
		}
		cancel()
		stopOperator()
		g.closeActiveConns()
		g.mu.Lock()
		g.closed = true
		g.mu.Unlock()
		<-httpErr
		if err != nil && !errors.Is(err, net.ErrClosed) {
			result = err
		} else {
			result = errors.New("operator gateway operator listener stopped unexpectedly")
		}
	}
	g.addrMu.Lock()
	g.httpAddr = ""
	g.addrMu.Unlock()
	return result
}

func (g *Gateway) closeActiveConns() {
	g.connMu.Lock()
	defer g.connMu.Unlock()
	for conn := range g.conns {
		_ = conn.Close()
	}
}

func (g *Gateway) serveOperator(ctx context.Context, listener net.Listener) error {
	var pending sync.WaitGroup
	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				pending.Wait()
				return nil
			}
			return err
		}
		g.connMu.Lock()
		if g.conns == nil {
			g.conns = map[net.Conn]struct{}{}
		}
		g.conns[conn] = struct{}{}
		g.connMu.Unlock()
		pending.Add(1)
		go func() {
			defer pending.Done()
			defer func() {
				g.connMu.Lock()
				delete(g.conns, conn)
				g.connMu.Unlock()
				_ = conn.Close()
			}()
			g.handleOperatorConn(conn)
		}()
	}
}

func (g *Gateway) handleOperatorConn(conn net.Conn) {
	_ = conn.SetDeadline(time.Now().Add(operatorSocketTimeout))
	g.peerMu.RLock()
	resolver := g.peerResolver
	g.peerMu.RUnlock()
	peer, err := resolver(conn)
	if err != nil {
		_ = writeOperatorFrame(conn, OperatorResponse{Version: OperatorGatewayVersion, Error: "unavailable"})
		drainOperatorRefusal(conn)
		return
	}
	principal, err := g.cfg.registry.authorize(peer, g.cfg.OperatorGID)
	if err != nil {
		class := "refused"
		switch {
		case errors.Is(err, errPeerUnregistered):
			class = "unregistered"
		case errors.Is(err, errPeerWrongGroup):
			class = "wrong-group"
		}
		g.log.Info("operator gateway: operator session refused", "reason", class)
		_ = writeOperatorFrame(conn, OperatorResponse{Version: OperatorGatewayVersion, Error: class})
		drainOperatorRefusal(conn)
		return
	}
	var request OperatorRequest
	if err = readOperatorFrame(conn, &request); err != nil {
		_ = writeOperatorFrame(conn, OperatorResponse{Version: OperatorGatewayVersion, Error: "malformed"})
		return
	}
	if request.Version != OperatorGatewayVersion {
		_ = writeOperatorFrame(conn, OperatorResponse{Version: OperatorGatewayVersion, Error: "wrong-version"})
		return
	}
	switch request.Operation {
	case "session":
		g.handleSessionRequest(conn, principal, request)
	case "action":
		if request.Action == nil || request.Role != "" {
			_ = writeOperatorFrame(conn, OperatorResponse{Version: OperatorGatewayVersion, Error: "malformed"})
			return
		}
		result, class := g.handleActionRequest(principal, *request.Action)
		if class != "" {
			_ = writeOperatorResponseFrame(conn, OperatorResponse{Version: OperatorGatewayVersion, Error: class})
			return
		}
		_ = writeOperatorResponseFrame(conn, OperatorResponse{Version: OperatorGatewayVersion, OK: true, Action: &result})
	default:
		_ = writeOperatorFrame(conn, OperatorResponse{Version: OperatorGatewayVersion, Error: "unknown-operation"})
	}
}

// drainOperatorRefusal prevents a close with unread request bytes from turning
// the refusal response into a connection reset (and an EPIPE on the client's
// write) before the client can read the gateway's classified refusal.
func drainOperatorRefusal(conn net.Conn) {
	if unixConn, ok := conn.(*net.UnixConn); ok {
		_ = unixConn.CloseWrite()
	}
	_ = conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	_, _ = io.Copy(io.Discard, io.LimitReader(conn, 1<<20))
}

func (g *Gateway) handleSessionRequest(conn net.Conn, principal OperatorPrincipal, request OperatorRequest) {
	role := request.Role
	if role == "" {
		role = principal.Roles[0]
	}
	if !validReadRole(role) || !slices.Contains(principal.Roles, role) {
		_ = writeOperatorFrame(conn, OperatorResponse{Version: OperatorGatewayVersion, Error: "role-not-allowed"})
		return
	}
	bootstrap, err := g.issueSessionBootstrap(principal, role)
	if err != nil {
		_ = writeOperatorFrame(conn, OperatorResponse{Version: OperatorGatewayVersion, Error: "unavailable"})
		return
	}
	_ = writeOperatorFrame(conn, OperatorResponse{Version: OperatorGatewayVersion, OK: true, Session: &bootstrap})
}

// ── U4 authenticated operator actions ───────────────────────────────────────

type actionRefusal struct {
	class string
	err   error
}

func (e *actionRefusal) Error() string {
	if e.err != nil {
		return e.class + ": " + e.err.Error()
	}
	return e.class
}

func actionRefuse(class string, err error) error {
	return &actionRefusal{class: class, err: err}
}

func actionErrorClass(err error) string {
	if err == nil {
		return ""
	}
	var refusal *actionRefusal
	if errors.As(err, &refusal) && refusal.class != "" {
		return refusal.class
	}
	var callErr *factory.V2GatewayCallError
	if errors.As(err, &callErr) && callErr.Class != "" {
		return callErr.Class
	}
	return "unavailable"
}

func (g *Gateway) handleActionRequest(principal OperatorPrincipal, request ActionRequest) (ActionResult, string) {
	ctx, cancel := context.WithTimeout(context.Background(), operatorSocketTimeout)
	defer cancel()
	result, err := g.performAction(ctx, principal, request)
	if err != nil {
		class := actionErrorClass(err)
		g.log.Info("operator gateway: action refused", "action", request.Action, "person", principal.Person, "reason", class)
		return ActionResult{}, class
	}
	g.log.Info("operator gateway: action served", "action", request.Action, "person", principal.Person)
	return result, ""
}

func (g *Gateway) actionDefaults(principal OperatorPrincipal) (string, string, string, error) {
	if strings.TrimSpace(g.cfg.TenantID) == "" {
		return "", "", "", actionRefuse("refused", errors.New("operator gateway tenant is not configured"))
	}
	if strings.TrimSpace(principal.TeamsUserID) == "" {
		return "", "", "", actionRefuse("refused", errors.New("operator principal has no Teams identity"))
	}
	if len(principal.Roles) == 0 || !validReadRole(principal.Roles[0]) {
		return "", "", "", actionRefuse("role-not-allowed", errors.New("operator principal has no enrolled role class"))
	}
	conversation := strings.TrimSpace(g.cfg.ConversationID)
	if conversation == "" {
		conversation = "local"
	}
	return g.cfg.Team, conversation, principal.Roles[0], nil
}

func validActionRequestID(value string) bool {
	if value == "" || strings.TrimSpace(value) != value || len(value) > factory.V2GatewayActionMaxRequestID {
		return false
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

func (g *Gateway) resolveActionRequestID(request ActionRequest, prefix string) (string, error) {
	if request.RequestID != "" {
		if !validActionRequestID(request.RequestID) {
			return "", actionRefuse("malformed", errors.New("invalid action request ID"))
		}
		return request.RequestID, nil
	}
	token, err := randomToken()
	if err != nil {
		return "", actionRefuse("unavailable", err)
	}
	return prefix + "-" + token[:24], nil
}

func (g *Gateway) newGatewayAction(principal OperatorPrincipal, purpose factory.V2GatewayActionPurpose, requestID string) (factory.V2GatewayAction, error) {
	team, conversation, role, err := g.actionDefaults(principal)
	if err != nil {
		return factory.V2GatewayAction{}, err
	}
	now := g.now().UTC()
	return factory.V2GatewayAction{
		Version: factory.V2GatewayActionVersion, Purpose: purpose,
		Project: g.cfg.Project, TenantID: g.cfg.TenantID, ConversationID: conversation,
		Person: principal.Person, TeamsUserID: principal.TeamsUserID, Role: role,
		Team: team, Sponsor: g.cfg.Sponsor, RequestID: requestID,
		IssuedAt: now, ExpiresAt: now.Add(chat.DefaultReplayWindow),
	}, nil
}

func (g *Gateway) signGatewayAction(action *factory.V2GatewayAction) error {
	if action == nil {
		return actionRefuse("malformed", errors.New("gateway action is missing"))
	}
	key := g.cfg.decisionKey
	if factory.V2GatewayActionReadOnly(action.Purpose) {
		key = g.cfg.readKey
	}
	if err := factory.SignV2GatewayAction(action, key); err != nil {
		return actionRefuse("wrong-key", err)
	}
	return nil
}

// sealGatewayAction caches and signs one gateway action. A retry with the
// same principal, purpose and request ID reuses the exact signed bytes so the
// coordinator returns its recorded outcome; changed content under the same
// request ID is refused as a conflict before it reaches the coordinator.
func (g *Gateway) sealGatewayAction(action *factory.V2GatewayAction) error {
	if action == nil {
		return actionRefuse("malformed", errors.New("gateway action is missing"))
	}
	semantic := *action
	semantic.IssuedAt = time.Time{}
	semantic.ExpiresAt = time.Time{}
	digest, err := semantic.ContentDigest()
	if err != nil {
		return actionRefuse("malformed", err)
	}
	key := action.Person + "\x00" + string(action.Purpose) + "\x00" + action.RequestID
	g.actionMu.Lock()
	defer g.actionMu.Unlock()
	if g.actionCache == nil {
		g.actionCache = map[string]cachedOperatorAction{}
	}
	now := g.now()
	if entry, ok := g.actionCache[key]; ok && now.Before(entry.expires) {
		if entry.semantic != digest {
			return actionRefuse("conflict", errors.New("changed action content under the same request ID"))
		}
		*action = entry.action
		return nil
	}
	if err := g.signGatewayAction(action); err != nil {
		return err
	}
	for existing, entry := range g.actionCache {
		if !now.Before(entry.expires) {
			delete(g.actionCache, existing)
		}
	}
	if len(g.actionCache) >= 4096 {
		return actionRefuse("unavailable", errors.New("gateway action replay cache is full"))
	}
	g.actionCache[key] = cachedOperatorAction{semantic: digest, action: *action, expires: action.ExpiresAt.UTC()}
	return nil
}

func (g *Gateway) callCoordinator(ctx context.Context, operation string, action factory.V2GatewayAction) (factory.V2GatewayResponse, error) {
	response, err := factory.CallV2Gateway(ctx, g.cfg.CoordinatorSocket, factory.V2GatewayRequest{
		Version: factory.V2GatewayVersion, Operation: operation, Action: &action,
	})
	if err != nil {
		return response, actionRefuse("unavailable", err)
	}
	if !response.OK {
		class := response.Error
		if class == "" {
			class = "refused"
		}
		return response, actionRefuse(class, errors.New("coordinator refused the action"))
	}
	return response, nil
}

func (g *Gateway) performAction(ctx context.Context, principal OperatorPrincipal, request ActionRequest) (ActionResult, error) {
	var result ActionResult
	switch request.Action {
	case OperatorActionTrialBegin, OperatorActionTrialEnd:
		return g.performTrialAction(ctx, principal, request)
	case OperatorActionSubmit, OperatorActionContribute:
		return g.performIntake(ctx, principal, request)
	case OperatorActionInspect:
		action, err := g.buildAction(principal, factory.V2GatewayActionPurposeInspect, request)
		if err != nil {
			return result, err
		}
		if err = g.sealGatewayAction(&action); err != nil {
			return result, err
		}
		response, err := g.callCoordinator(ctx, factory.V2GatewayActionInspect, action)
		if err != nil {
			return result, err
		}
		if response.View == nil {
			return result, actionRefuse("malformed", errors.New("coordinator returned no order view"))
		}
		result.View = response.View
		return result, nil
	case OperatorActionInbox:
		action, err := g.buildAction(principal, factory.V2GatewayActionPurposeInbox, request)
		if err != nil {
			return result, err
		}
		if err = g.sealGatewayAction(&action); err != nil {
			return result, err
		}
		response, err := g.callCoordinator(ctx, factory.V2GatewayInbox, action)
		if err != nil {
			return result, err
		}
		inbox := response.Inbox
		if inbox == nil {
			inbox = []factory.V2Delivery{}
		}
		result.Inbox = inbox
		return result, nil
	case OperatorActionAck:
		action, err := g.buildAction(principal, factory.V2GatewayActionPurposeAck, request)
		if err != nil {
			return result, err
		}
		action.Delivery = request.Delivery
		if err = g.sealGatewayAction(&action); err != nil {
			return result, err
		}
		response, err := g.callCoordinator(ctx, factory.V2GatewayAck, action)
		if err != nil {
			return result, err
		}
		if response.Delivery == nil || response.Receipt == nil {
			return result, actionRefuse("malformed", errors.New("coordinator returned no acknowledgement"))
		}
		result.Delivery, result.Receipt = response.Delivery, response.Receipt
		return result, nil
	case OperatorActionPickup:
		if request.Order == "" || request.Assignment == "" {
			return result, actionRefuse("malformed", errors.New("pickup needs an order and assignment"))
		}
		action, err := g.buildAction(principal, factory.V2GatewayActionPurposePickup, request)
		if err != nil {
			return result, err
		}
		action.Assignment = request.Assignment
		action.Decision, action.Package = request.Decision, request.Package
		if err = g.sealGatewayAction(&action); err != nil {
			return result, err
		}
		response, err := g.callCoordinator(ctx, factory.V2GatewayPickup, action)
		if err != nil {
			return result, err
		}
		if response.Pickup == nil {
			return result, actionRefuse("malformed", errors.New("coordinator returned no pickup"))
		}
		result.Pickup = response.Pickup
		return result, nil
	case OperatorActionConfirm:
		action, err := g.buildConfirmAction(principal, request)
		if err != nil {
			return result, err
		}
		response, err := g.callCoordinator(ctx, factory.V2GatewayConfirm, action)
		if err != nil {
			return result, err
		}
		if response.Confirmation == nil {
			return result, actionRefuse("malformed", errors.New("coordinator returned no confirmation"))
		}
		result.Confirmation = response.Confirmation
		return result, nil
	case OperatorActionPackageRoute:
		action, err := g.buildAction(principal, factory.V2GatewayActionPurposePackageRoute, request)
		if err != nil {
			return result, err
		}
		if err = g.sealGatewayAction(&action); err != nil {
			return result, err
		}
		response, err := g.callCoordinator(ctx, factory.V2GatewayPackageRoute, action)
		if err != nil {
			return result, err
		}
		if response.PackageRoute == nil {
			return result, actionRefuse("malformed", errors.New("coordinator returned no package route"))
		}
		result.PackageRoute = response.PackageRoute
		return result, nil
	case OperatorActionPackageStatus:
		action, err := g.buildAction(principal, factory.V2GatewayActionPurposePackageStatus, request)
		if err != nil {
			return result, err
		}
		if err = g.sealGatewayAction(&action); err != nil {
			return result, err
		}
		response, err := g.callCoordinator(ctx, factory.V2GatewayPackageStatus, action)
		if err != nil {
			return result, err
		}
		if response.PackageStatus == nil {
			return result, actionRefuse("malformed", errors.New("coordinator returned no package status"))
		}
		result.PackageStatus = response.PackageStatus
		return result, nil
	case OperatorActionFeedback:
		if request.Order == "" || request.Claim == nil {
			return result, actionRefuse("malformed", errors.New("feedback needs an order and claim"))
		}
		action, err := g.buildAction(principal, factory.V2GatewayActionPurposeFeedback, request)
		if err != nil {
			return result, err
		}
		action.Claim = request.Claim
		action.Advice = request.Advice
		if err = g.sealGatewayAction(&action); err != nil {
			return result, err
		}
		response, err := g.callCoordinator(ctx, factory.V2GatewayFeedback, action)
		if err != nil {
			return result, err
		}
		if response.FeedbackOutcome == nil {
			return result, actionRefuse("malformed", errors.New("coordinator returned no feedback outcome"))
		}
		result.Feedback = response.FeedbackOutcome
		return result, nil
	case OperatorActionFeedbackAsk:
		if request.Order == "" || request.Report == "" {
			return result, actionRefuse("malformed", errors.New("owner ask needs an order and report"))
		}
		action, err := g.buildAction(principal, factory.V2GatewayActionPurposeFeedbackAsk, request)
		if err != nil {
			return result, err
		}
		action.Report = request.Report
		if err = g.sealGatewayAction(&action); err != nil {
			return result, err
		}
		response, err := g.callCoordinator(ctx, factory.V2GatewayFeedbackAsk, action)
		if err != nil {
			return result, err
		}
		if response.DecisionRoute == nil {
			return result, actionRefuse("malformed", errors.New("coordinator returned no decision route"))
		}
		result.DecisionRoute = response.DecisionRoute
		return result, nil
	case OperatorActionResolve:
		if request.Order == "" || request.Resolution == nil {
			return result, actionRefuse("malformed", errors.New("resolution needs an order and resolution"))
		}
		action, err := g.buildAction(principal, factory.V2GatewayActionPurposeResolve, request)
		if err != nil {
			return result, err
		}
		action.Report = request.Report
		action.Resolution = request.Resolution
		if err = g.sealGatewayAction(&action); err != nil {
			return result, err
		}
		response, err := g.callCoordinator(ctx, factory.V2GatewayResolve, action)
		if err != nil {
			return result, err
		}
		if response.FeedbackOutcome == nil {
			return result, actionRefuse("malformed", errors.New("coordinator returned no feedback resolution"))
		}
		result.Feedback = response.FeedbackOutcome
		return result, nil
	case OperatorActionExport:
		action, err := g.buildAction(principal, factory.V2GatewayActionPurposeExport, request)
		if err != nil {
			return result, err
		}
		action.CandidateDigest = request.Digest
		if err = g.sealGatewayAction(&action); err != nil {
			return result, err
		}
		response, err := g.callCoordinator(ctx, factory.V2GatewayExport, action)
		if err != nil {
			return result, err
		}
		if response.Bundle == nil {
			return result, actionRefuse("malformed", errors.New("coordinator returned no export bundle"))
		}
		result.Export = response.Bundle
		return result, nil
	default:
		return result, actionRefuse("unknown-operation", errors.New("unknown operator action"))
	}
}

// buildAction builds an unsigned action carrying the order and request ID.
// Callers add purpose-specific fields and then seal it once.
func (g *Gateway) buildAction(principal OperatorPrincipal, purpose factory.V2GatewayActionPurpose, request ActionRequest) (factory.V2GatewayAction, error) {
	if strings.TrimSpace(request.Order) == "" {
		return factory.V2GatewayAction{}, actionRefuse("malformed", errors.New("action needs an order"))
	}
	requestID, err := g.resolveActionRequestID(request, string(purpose))
	if err != nil {
		return factory.V2GatewayAction{}, err
	}
	action, err := g.newGatewayAction(principal, purpose, requestID)
	if err != nil {
		return action, err
	}
	action.Order = request.Order
	return action, nil
}

func (g *Gateway) performIntake(ctx context.Context, principal OperatorPrincipal, request ActionRequest) (ActionResult, error) {
	var result ActionResult
	team, conversation, _, err := g.actionDefaults(principal)
	if err != nil {
		return result, err
	}
	if strings.TrimSpace(team) == "" {
		return result, actionRefuse("refused", errors.New("operator gateway team is not configured"))
	}
	requestID := request.RequestID
	if requestID == "" {
		token, tokenErr := randomToken()
		if tokenErr != nil {
			return result, actionRefuse("unavailable", tokenErr)
		}
		requestID = "req-" + token[:24]
	}
	if !validActionRequestID(requestID) {
		return result, actionRefuse("malformed", errors.New("invalid request ID"))
	}
	intake := chat.OrderIntake{
		Version: chat.OrderIntakeVersion, Project: g.cfg.Project, TenantID: g.cfg.TenantID,
		Person: principal.Person, TeamsUserID: principal.TeamsUserID,
		AccountType: chat.AccountTypeUser, ConversationID: conversation,
		Team: team, Sponsor: g.cfg.Sponsor, RequestID: requestID,
		MessageID: "local-msg-" + requestID, Text: request.Text, IssuedAt: g.now().UTC(),
	}
	switch request.Action {
	case OperatorActionSubmit:
		intake.Purpose = chat.OrderPurposeRequest
	case OperatorActionContribute:
		if request.Order == "" {
			return result, actionRefuse("malformed", errors.New("contribution needs an order"))
		}
		intake.Purpose = chat.OrderPurposeContribute
		intake.Order = request.Order
		intake.Revision = request.Revision
		intake.Parent = request.Parent
		intake.CandidateDigest = request.CandidateDigest
		intake.Generation = request.Generation
	default:
		return result, actionRefuse("unknown-operation", errors.New("unknown intake action"))
	}
	if err = g.SignIntake(&intake); err != nil {
		return result, actionRefuse("malformed", err)
	}
	var gatewayResult factory.V2GatewayResult
	if request.Action == OperatorActionSubmit {
		gatewayResult, err = factory.SubmitV2Gateway(ctx, g.cfg.CoordinatorSocket, intake)
	} else {
		gatewayResult, err = factory.ContributeV2Gateway(ctx, g.cfg.CoordinatorSocket, intake)
	}
	if err != nil {
		var callErr *factory.V2GatewayCallError
		if errors.As(err, &callErr) {
			class := callErr.Class
			if class == "" {
				class = "refused"
			}
			return result, actionRefuse(class, err)
		}
		return result, actionRefuse("unavailable", err)
	}
	result.Result = &gatewayResult
	return result, nil
}

func (g *Gateway) buildConfirmAction(principal OperatorPrincipal, request ActionRequest) (factory.V2GatewayAction, error) {
	var action factory.V2GatewayAction
	if request.Challenge == nil || request.Order == "" {
		return action, actionRefuse("malformed", errors.New("confirmation needs an order and challenge"))
	}
	challenge := *request.Challenge
	binding := challenge.Binding
	if binding.OrderID != request.Order || binding.Project != g.cfg.Project {
		return action, actionRefuse("stale", errors.New("challenge does not bind this order"))
	}
	if binding.Reviewer != principal.Person {
		return action, actionRefuse("wrong-person", errors.New("challenge is bound to another reviewer"))
	}
	if request.ConfirmVerdict == "" {
		return action, actionRefuse("malformed", errors.New("explicit confirmation verdict is required"))
	}
	if !binding.Purpose.VerdictAllowed(request.ConfirmVerdict) {
		return action, actionRefuse("malformed", errors.New("confirmation verdict does not match the decision purpose"))
	}
	var answerDecision *factory.V2DecisionAnswer
	var answerPackage *factory.V2PackageAnswer
	switch binding.Purpose {
	case chat.V2DecisionPackage:
		if request.Package == nil || request.Decision != nil || request.Package.Verdict != request.ConfirmVerdict {
			return action, actionRefuse("malformed", errors.New("package confirmation answer does not match the explicit verdict"))
		}
		copied := *request.Package
		answerPackage = &copied
	case chat.V2DecisionScope, chat.V2DecisionCheckpoint, chat.V2DecisionDispute:
		if request.Decision == nil || request.Package != nil || request.Decision.Verdict != request.ConfirmVerdict {
			return action, actionRefuse("malformed", errors.New("decision confirmation answer does not match the explicit verdict"))
		}
		copied := *request.Decision
		answerDecision = &copied
	default:
		return action, actionRefuse("malformed", errors.New("unsupported decision purpose"))
	}
	if challenge.Version != chat.OrderDecisionV2Version || challenge.Signature == "" ||
		challenge.IssuedAt.IsZero() || challenge.Deadline.IsZero() || !challenge.Deadline.After(challenge.IssuedAt) {
		return action, actionRefuse("malformed", errors.New("challenge is not a factory-signed invitation"))
	}
	event := chat.V2DecisionEvent{
		Challenge: challenge, TenantID: binding.TenantID, ConversationID: binding.ConversationID,
		UserID: binding.UserID, AccountType: chat.AccountTypeUser, Verdict: request.ConfirmVerdict,
		MessageID: "local-" + challenge.Nonce, ConfirmedAt: challenge.IssuedAt.UTC(),
	}
	if err := g.SignDecisionEvent(&event); err != nil {
		return action, actionRefuse("malformed", err)
	}
	action, err := g.newGatewayAction(principal, factory.V2GatewayActionPurposeConfirm, challenge.Nonce)
	if err != nil {
		return action, err
	}
	action.Order = request.Order
	action.RequestID = challenge.Nonce
	action.IssuedAt = challenge.IssuedAt.UTC()
	action.ExpiresAt = challenge.Deadline.UTC()
	action.Event = &event
	action.Decision = answerDecision
	action.Package = answerPackage
	if err = g.sealGatewayAction(&action); err != nil {
		return action, err
	}
	return action, nil
}

func (g *Gateway) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/gateway/session", g.handleSessionLink)
	mux.HandleFunc("/gateway/logout", g.handleSessionLogout)
	mux.HandleFunc("/gateway/trial/viewer", g.handleTrialViewerPage)
	mux.HandleFunc("/gateway/trial/viewer.js", g.handleTrialViewerAsset("viewer.js", "application/javascript; charset=utf-8"))
	mux.HandleFunc("/gateway/trial/viewer.css", g.handleTrialViewerAsset("styles.css", "text/css; charset=utf-8"))
	mux.HandleFunc("/gateway/trial/session", g.handleTrialViewerSession)
	mux.HandleFunc("/gateway/trial/stream", g.handleTrialViewerStream)
	mux.HandleFunc("/gateway/trial/input", g.handleTrialViewerInput)
	mux.HandleFunc("/gateway/trial/end", g.handleTrialViewerEnd)
	mux.HandleFunc("/api/", g.handleConsole)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeGatewayError(w, http.StatusNotFound, "not_found")
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		mux.ServeHTTP(w, r)
	})
}

func (g *Gateway) handleSessionLink(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeGatewayError(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	values, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || len(values) != 1 || len(values["token"]) != 1 || values["token"][0] == "" {
		writeGatewayError(w, http.StatusForbidden, "session_link_invalid")
		return
	}
	session, cookieToken, err := g.consumeSessionBootstrap(values["token"][0])
	if err != nil {
		writeGatewayError(w, http.StatusForbidden, "session_link_invalid")
		return
	}
	// A browser that already held a session drops it when switching to the
	// newly authenticated principal; sessions are never shared or rebound.
	g.logoutBrowserSession(r)
	g.setSessionCookie(w, r, cookieToken, session.ExpiresAt)
	w.Header().Set("Location", ordersPath)
	w.WriteHeader(http.StatusSeeOther)
}

func (g *Gateway) handleSessionLogout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeGatewayError(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	g.logoutBrowserSession(r)
	g.clearSessionCookie(w, r)
	w.WriteHeader(http.StatusNoContent)
}

func (g *Gateway) handleConsole(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeGatewayError(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	session, ok := g.sessionForRequest(r)
	if !ok {
		w.Header().Set("WWW-Authenticate", `Cookie realm="ESF local operator gateway"`)
		writeGatewayError(w, http.StatusUnauthorized, "session_required")
		return
	}
	if hasInboundIdentityHeaders(r) {
		writeGatewayError(w, http.StatusForbidden, "forged_headers")
		return
	}
	if r.URL.RawPath != "" {
		writeGatewayError(w, http.StatusForbidden, "order_read_denied")
		return
	}
	route, ok := parseConsoleOrdersPath(r.URL.Path)
	if !ok {
		writeGatewayError(w, http.StatusForbidden, "order_read_denied")
		return
	}
	switch route.kind {
	case consoleRouteIndex:
		query, valid := validateIndexQuery(r.URL.RawQuery)
		if !valid {
			writeGatewayError(w, http.StatusForbidden, "order_read_denied")
			return
		}
		g.proxyIndex(w, r, query)
	case consoleRouteDetail:
		if r.URL.RawQuery != "" || r.URL.ForceQuery {
			writeGatewayError(w, http.StatusForbidden, "order_read_denied")
			return
		}
		g.proxyDetail(w, r, session, route.orderID)
	case consoleRouteDownload:
		if r.URL.RawQuery != "" || r.URL.ForceQuery {
			writeGatewayError(w, http.StatusForbidden, "order_read_denied")
			return
		}
		g.proxyDownload(w, r, session, route.orderID, route.artifact)
	default:
		writeGatewayError(w, http.StatusForbidden, "order_read_denied")
	}
}

type consoleRouteKind int

const (
	consoleRouteNone consoleRouteKind = iota
	consoleRouteIndex
	consoleRouteDetail
	consoleRouteDownload
)

type consoleRoute struct {
	kind     consoleRouteKind
	orderID  string
	artifact string
}

// parseConsoleOrdersPath accepts only the three read-only order routes. Every
// segment is one bounded identifier; encoded separators, extra segments and
// non-order console routes are refused.
func parseConsoleOrdersPath(path string) (consoleRoute, bool) {
	if path == ordersPath {
		return consoleRoute{kind: consoleRouteIndex}, true
	}
	if !strings.HasPrefix(path, ordersPath+"/") {
		return consoleRoute{}, false
	}
	rest := strings.TrimPrefix(path, ordersPath+"/")
	parts := strings.Split(rest, "/")
	switch len(parts) {
	case 1:
		if !gatewayOrderIDPattern.MatchString(parts[0]) {
			return consoleRoute{}, false
		}
		return consoleRoute{kind: consoleRouteDetail, orderID: parts[0]}, true
	case 3:
		if parts[1] != "artifacts" || !gatewayOrderIDPattern.MatchString(parts[0]) ||
			!gatewayArtifactName.MatchString(parts[2]) {
			return consoleRoute{}, false
		}
		return consoleRoute{kind: consoleRouteDownload, orderID: parts[0], artifact: parts[2]}, true
	default:
		return consoleRoute{}, false
	}
}

func hasInboundIdentityHeaders(r *http.Request) bool {
	for _, name := range []string{orderIdentityHeader, orderHeadHeader, orderProjectionHeader, orderSubjectHeader} {
		if len(r.Header.Values(name)) != 0 {
			return true
		}
	}
	return false
}

func validateIndexQuery(raw string) (string, bool) {
	if raw == "" {
		return "", true
	}
	if len(raw) > 128 {
		return "", false
	}
	values, err := url.ParseQuery(raw)
	if err != nil {
		return "", false
	}
	canonical := url.Values{}
	for key, items := range values {
		if key != "limit" && key != "cursor" {
			return "", false
		}
		if len(items) != 1 || items[0] == "" || len(items[0]) > 18 {
			return "", false
		}
		for _, character := range items[0] {
			if character < '0' || character > '9' {
				return "", false
			}
		}
		if key == "limit" {
			limit, convErr := strconv.Atoi(items[0])
			if convErr != nil || limit < 1 || limit > 100 {
				return "", false
			}
		}
		canonical.Set(key, items[0])
	}
	return canonical.Encode(), true
}

func (g *Gateway) proxyIndex(w http.ResponseWriter, r *http.Request, query string) {
	resp, err := g.consoleGet(r.Context(), ordersPath, query, nil)
	if err != nil {
		writeGatewayError(w, http.StatusBadGateway, "console_unavailable")
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		writeGatewayError(w, http.StatusBadGateway, "console_unavailable")
		return
	}
	body, err := readBounded(resp.Body, maxConsoleIndexBytes)
	if err != nil {
		writeGatewayError(w, http.StatusBadGateway, "console_unavailable")
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
	g.log.Info("operator gateway: console read served", "route", "orders-index", "status", http.StatusOK)
}

func (g *Gateway) proxyDetail(w http.ResponseWriter, r *http.Request, session browserSession, orderID string) {
	detail, status, err := g.fetchFreshDetail(r.Context(), session, orderID)
	if err != nil {
		writeGatewayError(w, status, gatewayErrorCode(status))
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(detail.raw)
	g.log.Info("operator gateway: console read served", "route", "orders-detail", "status", http.StatusOK)
}

func (g *Gateway) proxyDownload(w http.ResponseWriter, r *http.Request, session browserSession, orderID, name string) {
	for attempt := 0; attempt < 2; attempt++ {
		detail, status, err := g.fetchFreshDetail(r.Context(), session, orderID)
		if err != nil {
			writeGatewayError(w, status, gatewayErrorCode(status))
			return
		}
		subject, ok := detail.artifacts[name]
		if !ok {
			writeGatewayError(w, http.StatusForbidden, "order_read_denied")
			return
		}
		path := ordersPath + "/" + orderID + "/artifacts/" + name
		assertion, err := g.SignConsoleRead(ConsoleReadAssertion{
			User: session.Person, Role: session.Role, Path: path,
			Head: detail.head, Projection: detail.projection, Subject: subject,
		})
		if err != nil {
			writeGatewayError(w, http.StatusBadGateway, "console_unavailable")
			return
		}
		headers := map[string]string{
			orderIdentityHeader:   assertion,
			orderHeadHeader:       detail.head,
			orderProjectionHeader: detail.projection,
		}
		if subject != "" {
			headers[orderSubjectHeader] = subject
		}
		resp, err := g.consoleGet(r.Context(), path, "", headers)
		if err != nil {
			writeGatewayError(w, http.StatusBadGateway, "console_unavailable")
			return
		}
		if resp.StatusCode == http.StatusOK {
			for _, header := range []string{"Content-Type", "Content-Disposition"} {
				if value := resp.Header.Get(header); value != "" {
					w.Header().Set(header, value)
				}
			}
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusOK)
			_, copyErr := io.Copy(w, resp.Body)
			_ = resp.Body.Close()
			if copyErr == nil {
				g.log.Info("operator gateway: console read served", "route", "orders-artifact", "status", http.StatusOK)
			}
			return
		}
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusForbidden && attempt == 0 {
			freshHead, headErr := g.fetchIndexHead(r.Context(), orderID)
			if headErr == nil && freshHead != detail.head {
				// The head moved between the detail refresh and the artifact
				// request. Re-resolve both before one retry; no stale bytes
				// were written.
				continue
			}
		}
		if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusNotFound {
			writeGatewayError(w, http.StatusForbidden, "order_read_denied")
			return
		}
		writeGatewayError(w, http.StatusBadGateway, "console_unavailable")
		return
	}
	writeGatewayError(w, http.StatusForbidden, "order_read_denied")
}

func gatewayErrorCode(status int) string {
	switch status {
	case http.StatusForbidden:
		return "order_read_denied"
	case http.StatusBadGateway:
		return "console_unavailable"
	default:
		return "order_read_denied"
	}
}

type consoleOrderRow struct {
	ID      string `json:"id"`
	Version string `json:"version"`
	Head    string `json:"head"`
}

type consoleDetailView struct {
	Schema     string `json:"schema"`
	ID         string `json:"id"`
	Version    string `json:"version"`
	Project    string `json:"project"`
	Head       string `json:"head"`
	Projection string `json:"projection"`
	Person     string `json:"person"`
	Role       string `json:"role"`
	Artifacts  []struct {
		Name    string `json:"name"`
		Subject string `json:"subject"`
	} `json:"artifacts"`
}

type detailResult struct {
	raw        []byte
	head       string
	projection string
	artifacts  map[string]string
}

func (g *Gateway) consoleGet(ctx context.Context, path, query string, headers map[string]string) (*http.Response, error) {
	if g.cfg.consoleURL == nil {
		return nil, errConsoleUnavailable
	}
	target := *g.cfg.consoleURL
	target.Path = path
	target.RawPath = ""
	target.RawQuery = query
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return nil, errConsoleUnavailable
	}
	request.Header.Set("Authorization", "Bearer "+g.cfg.consoleToken)
	for name, value := range headers {
		request.Header.Set(name, value)
	}
	response, err := g.httpClient.Do(request)
	if err != nil {
		return nil, errConsoleUnavailable
	}
	return response, nil
}

func (g *Gateway) fetchIndexHead(ctx context.Context, orderID string) (string, error) {
	cursor := ""
	for page := 0; page < maxConsoleIndexPages; page++ {
		queryValues := url.Values{"limit": []string{"100"}}
		if cursor != "" {
			queryValues.Set("cursor", cursor)
		}
		response, err := g.consoleGet(ctx, ordersPath, queryValues.Encode(), nil)
		if err != nil {
			return "", errConsoleUnavailable
		}
		body, readErr := readBounded(response.Body, maxConsoleIndexBytes)
		_ = response.Body.Close()
		if readErr != nil || response.StatusCode != http.StatusOK {
			return "", errConsoleUnavailable
		}
		rows, next, decodeErr := decodeConsoleIndex(body)
		if decodeErr != nil {
			return "", errConsoleUnavailable
		}
		for _, row := range rows {
			if row.ID != orderID {
				continue
			}
			if row.Version != factory.V2ViewVersion || !gatewayHeadPattern.MatchString(row.Head) {
				return "", errOrderReadDenied
			}
			return row.Head, nil
		}
		if next == "" || next == cursor {
			break
		}
		cursor = next
	}
	return "", errOrderReadDenied
}

func decodeConsoleIndex(body []byte) ([]consoleOrderRow, string, error) {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return nil, "", errors.New("empty console index")
	}
	switch trimmed[0] {
	case '[':
		var rows []consoleOrderRow
		if err := json.Unmarshal(trimmed, &rows); err != nil {
			return nil, "", err
		}
		return rows, "", nil
	case '{':
		var page struct {
			Orders []consoleOrderRow `json:"orders"`
			Page   struct {
				NextCursor string `json:"next_cursor"`
			} `json:"page"`
		}
		if err := json.Unmarshal(trimmed, &page); err != nil {
			return nil, "", err
		}
		if len(page.Page.NextCursor) > 18 {
			return nil, "", errors.New("invalid console index cursor")
		}
		for _, character := range page.Page.NextCursor {
			if character < '0' || character > '9' {
				return nil, "", errors.New("invalid console index cursor")
			}
		}
		return page.Orders, page.Page.NextCursor, nil
	default:
		return nil, "", errors.New("invalid console index")
	}
}

func (g *Gateway) fetchFreshDetail(ctx context.Context, session browserSession, orderID string) (detailResult, int, error) {
	head, err := g.fetchIndexHead(ctx, orderID)
	if err != nil {
		if errors.Is(err, errOrderReadDenied) {
			return detailResult{}, http.StatusForbidden, err
		}
		return detailResult{}, http.StatusBadGateway, err
	}
	for attempt := 0; attempt < 2; attempt++ {
		detail, status, err := g.fetchDetail(ctx, session, orderID, head)
		if err == nil {
			return detail, http.StatusOK, nil
		}
		stale := status == http.StatusForbidden || errors.Is(err, errStaleDetail)
		if stale && attempt == 0 {
			freshHead, headErr := g.fetchIndexHead(ctx, orderID)
			if headErr == nil && freshHead != head {
				head = freshHead
				continue
			}
			return detailResult{}, http.StatusForbidden, errOrderReadDenied
		}
		if stale {
			return detailResult{}, http.StatusForbidden, errOrderReadDenied
		}
		if errors.Is(err, errOrderReadDenied) {
			return detailResult{}, http.StatusForbidden, err
		}
		return detailResult{}, http.StatusBadGateway, errConsoleUnavailable
	}
	return detailResult{}, http.StatusForbidden, errOrderReadDenied
}

func (g *Gateway) fetchDetail(ctx context.Context, session browserSession, orderID, head string) (detailResult, int, error) {
	path := ordersPath + "/" + orderID
	assertion, err := g.SignConsoleRead(ConsoleReadAssertion{
		User: session.Person, Role: session.Role, Path: path, Head: head,
	})
	if err != nil {
		return detailResult{}, http.StatusBadGateway, errConsoleUnavailable
	}
	headers := map[string]string{
		orderIdentityHeader: assertion,
		orderHeadHeader:     head,
	}
	response, err := g.consoleGet(ctx, path, "", headers)
	if err != nil {
		return detailResult{}, http.StatusBadGateway, errConsoleUnavailable
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		if response.StatusCode == http.StatusForbidden || response.StatusCode == http.StatusNotFound {
			return detailResult{}, response.StatusCode, errOrderReadDenied
		}
		return detailResult{}, http.StatusBadGateway, errConsoleUnavailable
	}
	body, err := readBounded(response.Body, maxConsoleDetailBytes)
	if err != nil {
		return detailResult{}, http.StatusBadGateway, errConsoleUnavailable
	}
	detail, err := parseDetail(body, g.cfg.Project, session, orderID, head)
	if err != nil {
		return detailResult{}, statusForDetailError(err), err
	}
	return detail, http.StatusOK, nil
}

func parseDetail(body []byte, project string, session browserSession, orderID, head string) (detailResult, error) {
	var view consoleDetailView
	if err := json.Unmarshal(body, &view); err != nil {
		return detailResult{}, errConsoleUnavailable
	}
	if view.Head != head {
		return detailResult{}, errStaleDetail
	}
	if view.Schema != factory.V2ViewSchema || view.ID != orderID || view.Version != factory.V2ViewVersion ||
		view.Project != project || view.Person != session.Person || view.Role != session.Role ||
		!gatewayDigestPattern.MatchString(view.Projection) {
		return detailResult{}, errOrderReadDenied
	}
	artifacts := map[string]string{}
	for _, artifact := range view.Artifacts {
		if !gatewayArtifactName.MatchString(artifact.Name) {
			return detailResult{}, errOrderReadDenied
		}
		if _, duplicate := artifacts[artifact.Name]; duplicate {
			return detailResult{}, errOrderReadDenied
		}
		if artifact.Subject != "" && !gatewayDigestPattern.MatchString(artifact.Subject) {
			return detailResult{}, errOrderReadDenied
		}
		artifacts[artifact.Name] = artifact.Subject
	}
	return detailResult{
		raw: body, head: view.Head, projection: view.Projection, artifacts: artifacts,
	}, nil
}

func statusForDetailError(err error) int {
	switch {
	case errors.Is(err, errStaleDetail):
		return http.StatusForbidden
	case errors.Is(err, errOrderReadDenied):
		return http.StatusForbidden
	default:
		return http.StatusBadGateway
	}
}

func readBounded(reader io.Reader, limit int64) ([]byte, error) {
	if limit <= 0 {
		return nil, errors.New("invalid read limit")
	}
	data, err := io.ReadAll(io.LimitReader(reader, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("response exceeds %d bytes", limit)
	}
	return data, nil
}

func writeGatewayError(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": code})
}
