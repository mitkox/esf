package operator

// Gateway-hosted reviewer trial viewer and same-origin bridge to the relay's
// viewer channel. The page and assets are embedded; no CDN or external origin
// is loaded. Every request binds the authenticated gateway browser session to
// the exact reviewer, project, role, grant session, assignment and candidate.

import (
	"context"
	"crypto/tls"
	"embed"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/mitkox/esf/internal/factory"
)

//go:embed viewer/index.html viewer/styles.css viewer/viewer.js
var trialViewerAssets embed.FS

const (
	trialViewerInputMax = 4 << 10
	trialViewerEventMax = 128 << 10
)

// trialViewerBinding is returned only to the authenticated reviewer browser.
// It deliberately exposes no relay address, grant or journal material.
type trialViewerBinding struct {
	Schema          string    `json:"schema"`
	Order           string    `json:"order"`
	Session         string    `json:"session"`
	Assignment      string    `json:"assignment"`
	Reviewer        string    `json:"reviewer"`
	CandidateDigest string    `json:"candidate_digest"`
	PackageDigest   string    `json:"package_digest"`
	Fixture         string    `json:"fixture"`
	Origin          string    `json:"origin"`
	ExpiresAt       time.Time `json:"expires_at"`
	StreamURL       string    `json:"stream_url"`
	InputURL        string    `json:"input_url"`
	EndURL          string    `json:"end_url"`
}

// trialBridge is one gateway-to-relay viewer channel shared by the SSE stream
// and same-origin input POSTs of one reviewer browser session.
type trialBridge struct {
	mu     sync.Mutex
	viewer *factory.V2TrialViewerConn
	closed bool
	reason string
}

func (b *trialBridge) send(input factory.V2TrialInput) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b == nil || b.closed || b.viewer == nil {
		return errors.New("trial viewer channel is closed")
	}
	switch input.Type {
	case factory.V2TrialFrameKey:
		return b.viewer.SendKey(input.Text)
	case factory.V2TrialFramePointer:
		return b.viewer.SendPointer(input.X, input.Y)
	default:
		return errors.New("unsupported trial input frame")
	}
}

func (b *trialBridge) close(reason string) {
	if b == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return
	}
	b.closed = true
	b.reason = reason
	if b.viewer != nil {
		_ = b.viewer.Close()
	}
}

func (g *Gateway) ensureTrialBridge(ctx context.Context, state *trialViewerState) (*trialBridge, error) {
	state.mu.Lock()
	if state.closed {
		state.mu.Unlock()
		return nil, errors.New("trial viewer session is closed")
	}
	if state.bridge != nil {
		bridge := state.bridge
		state.mu.Unlock()
		return bridge, nil
	}
	state.mu.Unlock()
	bridge, err := g.dialTrialViewer(ctx, state)
	if err != nil {
		return nil, err
	}
	state.mu.Lock()
	if state.closed {
		state.mu.Unlock()
		bridge.close("trial viewer session is closed")
		return nil, errors.New("trial viewer session is closed")
	}
	if state.bridge != nil {
		existing := state.bridge
		state.mu.Unlock()
		bridge.close("duplicate viewer channel")
		return existing, nil
	}
	state.bridge = bridge
	state.mu.Unlock()
	return bridge, nil
}

func (g *Gateway) dialTrialViewer(ctx context.Context, state *trialViewerState) (*trialBridge, error) {
	result := state.result
	relay := result.Relay
	limits := factory.V2TrialLimits{}
	transport := &factory.V2TrialViewerTransport{
		RelayAddress: relay, AllowedRelays: []string{relay}, AllowedOrigins: []string{result.Origin},
		Limits: limits,
	}
	host, _, err := net.SplitHostPort(relay)
	if err != nil {
		return nil, errors.New("trial relay address is invalid")
	}
	if !isLoopbackHost(host) {
		cfg := &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: g.cfg.trialRelayRoots}
		if cfg.RootCAs == nil {
			cfg.RootCAs = nil
		}
		transport.TLS = cfg
	}
	hello := factory.V2TrialViewerHello{
		Session: result.Session, Origin: result.Origin, Fixture: result.Grant.Fixtures[0],
		Principal: result.Reviewer, Assignment: result.Assignment,
		PackageDigest: result.Grant.PackageDigest, InstructionsDigest: result.Grant.InstructionsDigest,
		EvidenceDigest: result.Grant.EvidenceDigest, ViewerAssertion: result.ViewerAssertion,
	}
	viewer, err := transport.OpenViewer(ctx, hello)
	if err != nil {
		return nil, err
	}
	return &trialBridge{viewer: viewer}, nil
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(strings.Trim(strings.TrimSpace(host), "[]"))
	return ip != nil && ip.IsLoopback()
}

func (g *Gateway) handleTrialViewerAsset(name, contentType string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if hasInboundIdentityHeaders(r) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		raw, err := trialViewerAssets.ReadFile("viewer/" + name)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", contentType)
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if r.Method == http.MethodGet {
			_, _ = w.Write(raw)
		}
	}
}

func (g *Gateway) trialViewerRequest(w http.ResponseWriter, r *http.Request, method string) (*trialViewerState, bool) {
	if r.Method != method {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return nil, false
	}
	if hasInboundIdentityHeaders(r) {
		http.Error(w, "forged identity headers are refused", http.StatusForbidden)
		return nil, false
	}
	ticket := r.URL.Query().Get("ticket")
	state, err := g.trialViewerFor(ticket)
	if err != nil {
		http.Error(w, "trial viewer refused", http.StatusForbidden)
		return nil, false
	}
	session, status, reason := g.verifyTrialViewerSession(r, state)
	if status != 0 {
		_ = session
		http.Error(w, "trial viewer refused: "+reason, status)
		return nil, false
	}
	return state, true
}

func (g *Gateway) handleTrialViewerPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := g.trialViewerRequest(w, r, http.MethodGet); !ok {
		return
	}
	raw, err := trialViewerAssets.ReadFile("viewer/index.html")
	if err != nil {
		http.Error(w, "viewer is unavailable", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; connect-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; frame-ancestors 'none'")
	_, _ = w.Write(raw)
}

func (g *Gateway) handleTrialViewerSession(w http.ResponseWriter, r *http.Request) {
	state, ok := g.trialViewerRequest(w, r, http.MethodGet)
	if !ok {
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_ = json.NewEncoder(w).Encode(g.trialViewerResponse(state))
}

func (g *Gateway) handleTrialViewerStream(w http.ResponseWriter, r *http.Request) {
	state, ok := g.trialViewerRequest(w, r, http.MethodGet)
	if !ok {
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming is unavailable", http.StatusInternalServerError)
		return
	}
	ctx := r.Context()
	bridge, err := g.ensureTrialBridge(ctx, state)
	if err != nil {
		http.Error(w, "trial relay unavailable", http.StatusBadGateway)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	flusher.Flush()
	emit := func(event string, payload any) bool {
		raw, err := json.Marshal(payload)
		if err != nil || len(raw) > trialViewerEventMax {
			return false
		}
		if _, err = io.WriteString(w, "event: "+event+"\ndata: "); err != nil {
			return false
		}
		if _, err = w.Write(raw); err != nil {
			return false
		}
		if _, err = io.WriteString(w, "\n\n"); err != nil {
			return false
		}
		flusher.Flush()
		return true
	}
	for {
		display, readErr := bridge.viewer.ReadDisplay()
		if readErr != nil {
			reason := bridge.closeReason()
			if reason == "" {
				reason = "trial session closed"
			}
			emit("close", map[string]string{"reason": reason})
			g.clearTrialBridge(state, bridge)
			return
		}
		frame := map[string]string{
			"type": display.Type, "fixture": display.Fixture, "text": display.Text,
		}
		if !emit("frame", frame) {
			bridge.close("viewer stream closed")
			g.clearTrialBridge(state, bridge)
			return
		}
		select {
		case <-ctx.Done():
			bridge.close("viewer stream cancelled")
			g.clearTrialBridge(state, bridge)
			return
		default:
		}
	}
}

func (b *trialBridge) closeReason() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.reason
}

func (g *Gateway) clearTrialBridge(state *trialViewerState, bridge *trialBridge) {
	state.mu.Lock()
	if state.bridge == bridge {
		state.bridge = nil
	}
	state.mu.Unlock()
}

func (g *Gateway) handleTrialViewerInput(w http.ResponseWriter, r *http.Request) {
	state, ok := g.trialViewerRequest(w, r, http.MethodPost)
	if !ok {
		return
	}
	defer r.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(r.Body, trialViewerInputMax+1))
	if err != nil || len(raw) == 0 || len(raw) > trialViewerInputMax {
		http.Error(w, "invalid trial input", http.StatusBadRequest)
		return
	}
	var payload struct {
		Type    string `json:"type"`
		Text    string `json:"text"`
		X       int    `json:"x"`
		Y       int    `json:"y"`
		Session string `json:"session"`
	}
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.DisallowUnknownFields()
	if err = decoder.Decode(&payload); err != nil {
		http.Error(w, "invalid trial input", http.StatusBadRequest)
		return
	}
	if payload.Session != "" && payload.Session != state.result.Session {
		http.Error(w, "cross-session input refused", http.StatusForbidden)
		return
	}
	input := factory.V2TrialInput{Text: payload.Text, X: payload.X, Y: payload.Y}
	switch payload.Type {
	case factory.V2TrialFrameKey:
		input.Type = factory.V2TrialFrameKey
		if payload.Text == "" || payload.X != 0 || payload.Y != 0 {
			http.Error(w, "invalid keyboard input", http.StatusBadRequest)
			return
		}
	case factory.V2TrialFramePointer:
		input.Type = factory.V2TrialFramePointer
		if payload.Text != "" {
			http.Error(w, "invalid pointer input", http.StatusBadRequest)
			return
		}
	default:
		http.Error(w, "unsupported trial input", http.StatusBadRequest)
		return
	}
	bridge, err := g.ensureTrialBridge(r.Context(), state)
	if err != nil {
		http.Error(w, "trial relay unavailable", http.StatusBadGateway)
		return
	}
	if err = bridge.send(input); err != nil {
		http.Error(w, "trial viewer channel is closed", http.StatusConflict)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, `{"ok":true}`)
}

func (g *Gateway) handleTrialViewerEnd(w http.ResponseWriter, r *http.Request) {
	state, ok := g.trialViewerRequest(w, r, http.MethodPost)
	if !ok {
		return
	}
	client, err := g.trialClient()
	if err != nil {
		http.Error(w, "trial service unavailable", http.StatusBadGateway)
		return
	}
	now := g.now().UTC()
	action := factory.V2TrialGatewayAction{
		Version: factory.V2TrialGatewayActionVersion, Purpose: factory.V2TrialPurposeEnd,
		Project: g.cfg.Project, TenantID: g.cfg.TenantID, Person: state.reviewer,
		Role: state.result.Role, Order: state.result.Order, Session: state.result.Session,
		RequestID: "viewer-end-" + state.result.Session, IssuedAt: now, ExpiresAt: now.Add(5 * time.Minute),
	}
	if err = factory.SignV2TrialGatewayAction(&action, g.cfg.decisionKey); err != nil {
		http.Error(w, "trial end refused", http.StatusForbidden)
		return
	}
	lease, err := client.End(r.Context(), action)
	if err != nil {
		http.Error(w, "trial end refused", http.StatusForbidden)
		return
	}
	g.closeTrialViewers(state.result.Order, state.result.Session)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(TrialEndResult{
		Schema: TrialGatewayResultSchema, Order: state.result.Order, Session: lease.Session,
		Reviewer: lease.Reviewer, State: lease.State, EndRequestedAt: lease.EndRequestedAt,
		Retired: lease.Retired, ExpiresAt: lease.ExpiresAt,
	})
}
