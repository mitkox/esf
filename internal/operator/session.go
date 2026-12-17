package operator

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"slices"
	"time"
)

const (
	// OperatorGatewayVersion pins the private operator socket frame version.
	OperatorGatewayVersion = "esf/operator/gateway/v1"

	operatorSocketTimeout = 10 * time.Second
	operatorFrameMax      = 64 << 10
	// operatorActionResponseMax bounds one action response carrying an export
	// bundle or presentation. Requests stay at operatorFrameMax.
	operatorActionResponseMax = 384 << 20

	sessionCookieName = "esf_operator_session"
	sessionMaxEntries = 1024

	// gatewayReadLifetime is how long one gateway-to-console read assertion
	// lives. The console requires at most 60 seconds.
	gatewayReadLifetime = 30 * time.Second
)

// OperatorRequest is one bounded request frame on the private operator socket.
// The socket peer is authenticated before any frame is read.
type OperatorRequest struct {
	Version   string         `json:"version"`
	Operation string         `json:"operation"`
	Role      string         `json:"role,omitempty"`
	Action    *ActionRequest `json:"action,omitempty"`
}

// SessionBootstrap is a one-time loopback browser session link bound to the
// authenticated local principal. The URL contains a single-use token and is
// printed only to the authenticated caller; it is never logged.
type SessionBootstrap struct {
	URL       string    `json:"url"`
	ExpiresAt time.Time `json:"expires_at"`
	Person    string    `json:"person"`
	Project   string    `json:"project"`
	Role      string    `json:"role"`
}

// OperatorResponse is one bounded response frame on the private operator
// socket. Error carries only a stable class.
type OperatorResponse struct {
	Version string            `json:"version"`
	OK      bool              `json:"ok"`
	Error   string            `json:"error,omitempty"`
	Session *SessionBootstrap `json:"session,omitempty"`
	Action  *ActionResult     `json:"action,omitempty"`
}

// OperatorRefusalError reports a classified refusal from the operator socket.
type OperatorRefusalError struct{ Class string }

func (e *OperatorRefusalError) Error() string {
	return "operator gateway refused the request: " + e.Class
}

type pendingBootstrap struct {
	Person    string
	Project   string
	Role      string
	ExpiresAt time.Time
}

type browserSession struct {
	Person    string
	Project   string
	Role      string
	ExpiresAt time.Time
}

// RequestSession asks the local gateway for a one-time browser session link.
// The caller is authenticated by the kernel peer credentials of its connection
// to the group-owned operator socket; this CLI never reads a gateway key.
func RequestSession(ctx context.Context, socket, role string) (SessionBootstrap, error) {
	var bootstrap SessionBootstrap
	if !filepath.IsAbs(socket) || filepath.Clean(socket) != socket {
		return bootstrap, errors.New("operator socket must be an absolute canonical path")
	}
	dialCtx, cancel := context.WithTimeout(ctx, operatorSocketTimeout)
	defer cancel()
	var dialer net.Dialer
	conn, err := dialer.DialContext(dialCtx, "unix", socket)
	if err != nil {
		return bootstrap, err
	}
	defer conn.Close()
	stop := context.AfterFunc(dialCtx, func() { _ = conn.Close() })
	defer stop()
	_ = conn.SetDeadline(time.Now().Add(operatorSocketTimeout))
	if err = writeOperatorFrame(conn, OperatorRequest{
		Version: OperatorGatewayVersion, Operation: "session", Role: role,
	}); err != nil {
		return bootstrap, err
	}
	var response OperatorResponse
	if err = readOperatorFrame(conn, &response); err != nil {
		return bootstrap, err
	}
	if response.Version != OperatorGatewayVersion {
		return bootstrap, errors.New("operator gateway response version mismatch")
	}
	if !response.OK {
		class := response.Error
		if class == "" {
			class = "refused"
		}
		return bootstrap, &OperatorRefusalError{Class: class}
	}
	if response.Session == nil {
		return bootstrap, errors.New("operator gateway returned no session")
	}
	return *response.Session, nil
}

// issueSessionBootstrap mints one single-use bootstrap token bound to the
// authenticated principal, project and role class. The raw token is returned
// only inside the session URL.
func (g *Gateway) issueSessionBootstrap(principal OperatorPrincipal, role string) (SessionBootstrap, error) {
	var bootstrap SessionBootstrap
	if role == "" {
		if len(principal.Roles) == 0 {
			return bootstrap, errors.New("operator has no read role")
		}
		role = principal.Roles[0]
	}
	if !validReadRole(role) || !slices.Contains(principal.Roles, role) {
		return bootstrap, errors.New("operator role class is not enrolled")
	}
	base, err := g.sessionBaseURL()
	if err != nil {
		return bootstrap, err
	}
	token, err := randomToken()
	if err != nil {
		return bootstrap, err
	}
	now := g.now()
	expires := now.Add(g.cfg.bootstrapTTL)
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return bootstrap, errors.New("operator gateway is closing")
	}
	g.pruneLocked(now)
	if len(g.bootstraps) >= sessionMaxEntries {
		return bootstrap, errors.New("operator gateway has too many pending sessions")
	}
	g.bootstraps[tokenHash(token)] = pendingBootstrap{
		Person: principal.Person, Project: principal.Project, Role: role, ExpiresAt: expires,
	}
	parsed, err := url.Parse(base)
	if err != nil {
		return bootstrap, errors.New("operator session base URL is invalid")
	}
	parsed.Path = "/gateway/session"
	parsed.RawQuery = url.Values{"token": []string{token}}.Encode()
	bootstrap = SessionBootstrap{
		URL: parsed.String(), ExpiresAt: expires,
		Person: principal.Person, Project: principal.Project, Role: role,
	}
	g.log.Info("operator gateway: session link issued",
		"person", principal.Person, "project", principal.Project, "role", role)
	return bootstrap, nil
}

// consumeSessionBootstrap atomically consumes one single-use bootstrap token
// and creates a fresh per-operator browser session. A consumed, unknown or
// expired token is refused; the second browser cannot reuse the first link.
func (g *Gateway) consumeSessionBootstrap(token string) (browserSession, string, error) {
	var session browserSession
	if token == "" || len(token) > 256 {
		return session, "", errors.New("invalid session link")
	}
	now := g.now()
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return session, "", errors.New("operator gateway is closing")
	}
	key := tokenHash(token)
	pending, ok := g.bootstraps[key]
	delete(g.bootstraps, key)
	g.pruneLocked(now)
	if !ok || !now.Before(pending.ExpiresAt) {
		return session, "", errors.New("session link is invalid or expired")
	}
	if pending.Project != g.cfg.Project || !validReadRole(pending.Role) || !validPerson(pending.Person) {
		return session, "", errors.New("session link is not valid for this project")
	}
	if len(g.sessions) >= sessionMaxEntries {
		return session, "", errors.New("operator gateway has too many active sessions")
	}
	cookieToken, err := randomToken()
	if err != nil {
		return session, "", err
	}
	session = browserSession{
		Person: pending.Person, Project: pending.Project, Role: pending.Role,
		ExpiresAt: now.Add(g.cfg.sessionTTL),
	}
	g.sessions[tokenHash(cookieToken)] = session
	g.log.Info("operator gateway: browser session opened",
		"person", session.Person, "project", session.Project, "role", session.Role)
	return session, cookieToken, nil
}

func (g *Gateway) pruneLocked(now time.Time) {
	for key, pending := range g.bootstraps {
		if !now.Before(pending.ExpiresAt) {
			delete(g.bootstraps, key)
		}
	}
	for key, session := range g.sessions {
		if !now.Before(session.ExpiresAt) {
			delete(g.sessions, key)
		}
	}
}

// sessionForRequest authenticates one browser request from its session cookie.
// The cookie is an opaque random token; all identity facts stay server-side.
func (g *Gateway) sessionForRequest(r *http.Request) (browserSession, bool) {
	var session browserSession
	cookies := r.Cookies()
	var matches []*http.Cookie
	for _, cookie := range cookies {
		if cookie.Name == sessionCookieName {
			matches = append(matches, cookie)
		}
	}
	if len(matches) != 1 || matches[0].Value == "" || len(matches[0].Value) > 256 {
		return session, false
	}
	key := tokenHash(matches[0].Value)
	now := g.now()
	g.mu.Lock()
	defer g.mu.Unlock()
	stored, ok := g.sessions[key]
	if !ok {
		return session, false
	}
	if !now.Before(stored.ExpiresAt) {
		delete(g.sessions, key)
		return session, false
	}
	if stored.Project != g.cfg.Project || !validReadRole(stored.Role) {
		delete(g.sessions, key)
		return session, false
	}
	return stored, true
}

// logoutBrowserSession removes only the presented session. Other operators'
// sessions remain valid and expire independently.
func (g *Gateway) logoutBrowserSession(r *http.Request) {
	cookies := r.Cookies()
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, cookie := range cookies {
		if cookie.Name != sessionCookieName || cookie.Value == "" {
			continue
		}
		key := tokenHash(cookie.Value)
		if stored, ok := g.sessions[key]; ok {
			delete(g.sessions, key)
			g.log.Info("operator gateway: browser session closed",
				"person", stored.Person, "project", stored.Project, "role", stored.Role)
		}
	}
}

func (g *Gateway) setSessionCookie(w http.ResponseWriter, r *http.Request, token string, expires time.Time) {
	cookie := &http.Cookie{
		Name:     sessionCookieName,
		Value:    token,
		Path:     "/",
		Expires:  expires.UTC(),
		MaxAge:   int(g.cfg.sessionTTL / time.Second),
		HttpOnly: true,
		Secure:   g.secureCookies(r),
		SameSite: http.SameSiteStrictMode,
	}
	http.SetCookie(w, cookie)
}

func (g *Gateway) clearSessionCookie(w http.ResponseWriter, r *http.Request) {
	cookie := &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		Expires:  time.Unix(1, 0).UTC(),
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   g.secureCookies(r),
		SameSite: http.SameSiteStrictMode,
	}
	http.SetCookie(w, cookie)
}

func (g *Gateway) secureCookies(r *http.Request) bool {
	return g.cfg.tlsConfig != nil || (r != nil && r.TLS != nil)
}

// sessionBaseURL derives the browser-facing scheme and host from the bound
// listener. A wildcard listener advertises the loopback address so the
// one-time link stays local; a non-loopback TLS listener advertises its host.
func (g *Gateway) sessionBaseURL() (string, error) {
	g.addrMu.RLock()
	address := g.httpAddr
	g.addrMu.RUnlock()
	if address == "" {
		return "", errors.New("operator gateway browser listener is not ready")
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return "", errors.New("operator gateway browser listener address is invalid")
	}
	if host == "" {
		host = "127.0.0.1"
	} else if ip := net.ParseIP(host); ip != nil && ip.IsUnspecified() {
		host = "127.0.0.1"
	}
	scheme := "http"
	if g.cfg.tlsConfig != nil {
		scheme = "https"
	}
	return scheme + "://" + net.JoinHostPort(host, port), nil
}

func randomToken() (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw[:]), nil
}

func tokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return string(sum[:])
}

func writeOperatorFrame(w io.Writer, value any) error {
	return writeOperatorFrameLimit(w, value, operatorFrameMax)
}

func writeOperatorResponseFrame(w io.Writer, value any) error {
	return writeOperatorFrameLimit(w, value, operatorActionResponseMax)
}

func writeOperatorFrameLimit(w io.Writer, value any, limit int) error {
	raw, err := json.Marshal(value)
	if err != nil || len(raw) == 0 || len(raw) > limit {
		return errors.New("invalid operator gateway frame")
	}
	var head [4]byte
	binary.BigEndian.PutUint32(head[:], uint32(len(raw)))
	if _, err = w.Write(head[:]); err != nil {
		return err
	}
	_, err = w.Write(raw)
	return err
}

func readOperatorFrame(r io.Reader, value any) error {
	return readOperatorFrameLimit(r, value, operatorFrameMax)
}

func readOperatorResponseFrame(r io.Reader, value any) error {
	return readOperatorFrameLimit(r, value, operatorActionResponseMax)
}

func readOperatorFrameLimit(r io.Reader, value any, limit int) error {
	var head [4]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return err
	}
	size := binary.BigEndian.Uint32(head[:])
	if size == 0 || int64(size) > int64(limit) {
		return errors.New("invalid operator gateway frame")
	}
	raw := make([]byte, size)
	if _, err := io.ReadFull(r, raw); err != nil {
		return err
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(value); err != nil {
		return errors.New("invalid operator gateway frame")
	}
	if decoder.Decode(new(any)) != io.EOF {
		return errors.New("invalid operator gateway frame")
	}
	return nil
}
