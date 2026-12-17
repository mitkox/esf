package operator

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mitkox/esf/internal/factory"
)

func startTrialViewerGateway(t *testing.T) (*gatewayTestSetup, *Gateway, string, *fakeTrialCoordinator, string) {
	t.Helper()
	addr := freeLoopbackAddress(t)
	coord := newFakeTrialCoordinator(t, addr)
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	cfgPath := coord.writeConfig(t, dir, addr, func(m map[string]any) {
		m["allowed_relays"] = []string{addr}
	}, 0600)
	cfg, err := LoadRelayConfig(cfgPath)
	if err != nil {
		t.Fatalf("load relay config: %v", err)
	}
	startRelayService(t, cfg)
	waitFor(t, "relay control subscription", func() bool { return coord.subscriberCount() == 1 })
	s := newGatewayTestSetup(t)
	pubPath := filepath.Join(s.dir, "coordinator.pem")
	writeRelayPublicKeyFile(t, pubPath, coord.pub)
	gateway := s.newGateway(t, func(c *Config) {
		c.TrialSocket = coord.socket
		c.CoordinatorPublicKeyFile = pubPath
	})
	baseURL, _ := startTestGateway(t, gateway)
	return s, gateway, baseURL, coord, pubPath
}

func viewerTestBegin(t *testing.T, gateway *Gateway, baseURL string, peer PeerIdentity, order, assignment, requestID string) (sessionClient, TrialBeginResult, string) {
	t.Helper()
	session := openTestSession(t, gateway, baseURL, peer, "")
	opClient, err := NewClient(gateway.cfg.Socket)
	if err != nil {
		t.Fatal(err)
	}
	begin, err := opClient.TrialBegin(t.Context(), order, assignment, "", requestID)
	if err != nil {
		t.Fatalf("gateway trial begin: %v", err)
	}
	parsed, err := url.Parse(begin.ViewerURL)
	if err != nil {
		t.Fatal(err)
	}
	ticket := parsed.Query().Get("ticket")
	if ticket == "" {
		t.Fatalf("viewer URL has no ticket: %q", begin.ViewerURL)
	}
	return session, begin, ticket
}

func TestGatewayTrialViewerAssetsBindingsBridgeAndEnd(t *testing.T) {
	s, gateway, baseURL, coord, _ := startTrialViewerGateway(t)
	_ = s
	session, begin, ticket := viewerTestBegin(t, gateway, baseURL, operatorPeer(1001), "v2-order-1", "trial-ana", "viewer-begin-1")
	if begin.Reviewer != "ana" || begin.Assignment != "trial-ana" || begin.Order != "v2-order-1" ||
		!strings.Contains(begin.ViewerURL, "/gateway/trial/viewer?ticket=") {
		t.Fatalf("gateway trial begin result: %+v", begin)
	}
	viewerURL := begin.ViewerURL
	// No unauthenticated or wrong-role/wrong-reviewer session reads the viewer.
	anon := &http.Client{Timeout: 5 * time.Second}
	response, err := anon.Get(viewerURL)
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("anonymous viewer page status = %d, want 401", response.StatusCode)
	}
	tom := openTestSession(t, gateway, baseURL, operatorPeer(1002), "reader")
	response, err = tom.client.Get(viewerURL)
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusForbidden {
		t.Fatalf("wrong-reviewer viewer page status = %d, want 403", response.StatusCode)
	}
	reader := openTestSession(t, gateway, baseURL, operatorPeer(1001), "reader")
	response, err = reader.client.Get(viewerURL)
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusForbidden {
		t.Fatalf("wrong-role viewer page status = %d, want 403", response.StatusCode)
	}
	// A bad ticket is refused even with a valid reviewer session.
	response, err = session.client.Get(baseURL + "/gateway/trial/viewer?ticket=not-a-ticket")
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusForbidden {
		t.Fatalf("unknown ticket status = %d, want 403", response.StatusCode)
	}
	// Embedded page and assets contain no external URLs or CDNs and are
	// served with a self-only CSP.
	response, err = session.client.Get(viewerURL)
	if err != nil {
		t.Fatal(err)
	}
	html, _ := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("viewer page status = %d body=%s", response.StatusCode, html)
	}
	csp := response.Header.Get("Content-Security-Policy")
	if !strings.Contains(csp, "default-src 'self'") || !strings.Contains(csp, "frame-ancestors 'none'") {
		t.Fatalf("viewer CSP = %q", csp)
	}
	if !strings.Contains(string(html), "Reviewer trial") || !strings.Contains(string(html), "/gateway/trial/viewer.js") {
		t.Fatalf("viewer page missing embedded shell: %s", html)
	}
	for _, asset := range []struct{ path, media, marker string }{
		{"/gateway/trial/viewer.js", "javascript", "EventSource"},
		{"/gateway/trial/viewer.css", "text/css", "display"},
	} {
		response, err = session.client.Get(baseURL + asset.path)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(response.Body)
		_ = response.Body.Close()
		if response.StatusCode != http.StatusOK || !strings.Contains(response.Header.Get("Content-Type"), asset.media) ||
			!strings.Contains(string(raw), asset.marker) {
			t.Fatalf("viewer asset %s: status=%d type=%q body=%s", asset.path, response.StatusCode, response.Header.Get("Content-Type"), raw)
		}
		for _, forbidden := range []string{"http://", "https://", "//cdn", "cdn.", "unpkg", "googleapis", "eval("} {
			if strings.Contains(string(raw), forbidden) {
				t.Fatalf("embedded asset %s references external/unsafe content %q", asset.path, forbidden)
			}
		}
	}
	for _, raw := range []string{string(html)} {
		for _, forbidden := range []string{"http://", "https://", "//cdn", "cdn.", "unpkg", "googleapis"} {
			if strings.Contains(raw, forbidden) {
				t.Fatalf("embedded page references external content %q", forbidden)
			}
		}
	}
	// Asset route refuses mutations and forged identity headers.
	request, err := http.NewRequest(http.MethodPost, baseURL+"/gateway/trial/viewer.js", nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err = session.client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST asset status = %d, want 405", response.StatusCode)
	}
	request, _ = http.NewRequest(http.MethodGet, viewerURL, nil)
	request.Header.Set(orderIdentityHeader, "forged")
	response, err = session.client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusForbidden {
		t.Fatalf("forged identity header status = %d, want 403", response.StatusCode)
	}
	// The ticket is bound to the first authenticated reviewer browser session;
	// another session of the same reviewer cannot reuse it.
	secondAna := openTestSession(t, gateway, baseURL, operatorPeer(1001), "")
	response, err = secondAna.client.Get(viewerURL)
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusForbidden {
		t.Fatalf("second reviewer session reusing the ticket status = %d, want 403", response.StatusCode)
	}
	// The binding returned to the browser exposes no relay address, grant or
	// assertion material and is bound to the exact session/reviewer.
	response, err = session.client.Get(baseURL + "/gateway/trial/session?ticket=" + url.QueryEscape(ticket))
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("viewer session binding status = %d body=%s", response.StatusCode, raw)
	}
	var fields map[string]any
	if err = json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"relay", "grant", "ticket", "assertion"} {
		for key := range fields {
			if strings.Contains(strings.ToLower(key), forbidden) {
				t.Fatalf("viewer binding exposes %q: %s", key, raw)
			}
		}
	}
	if fields["reviewer"] != "ana" || fields["assignment"] != "trial-ana" || fields["session"] != begin.Session ||
		fields["stream_url"] != "/gateway/trial/stream" || fields["input_url"] != "/gateway/trial/input" ||
		fields["end_url"] != "/gateway/trial/end" {
		t.Fatalf("viewer binding fields = %v", fields)
	}
	// Expired viewer grants are refused.
	oldNow := gateway.now
	gateway.now = func() time.Time { return begin.ExpiresAt.Add(time.Minute) }
	response, err = session.client.Get(viewerURL)
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	gateway.now = oldNow
	if response.StatusCode != http.StatusForbidden {
		t.Fatalf("expired viewer grant status = %d, want 403", response.StatusCode)
	}
	// Attach the disposable guest at the relay, then stream display/export
	// frames through the gateway's same-origin bridge.
	time.Sleep(150 * time.Millisecond)
	guestTr := &factory.V2TrialTransport{RelayAddress: coord.relay, AllowedRelays: []string{coord.relay}}
	guest, err := guestTr.OpenGuest(t.Context(), factory.V2TrialGuestHello{
		Session: begin.Session, Guest: begin.Grant.Guests[0], Fixture: begin.Grant.Fixtures[0],
		Ticket: coord.ticketFor(begin.Session),
	})
	if err != nil {
		t.Fatalf("open viewer-bound guest: %v", err)
	}
	defer guest.Close()
	streamCtx, stopStream := context.WithCancel(t.Context())
	streamReq, err := http.NewRequestWithContext(streamCtx, http.MethodGet,
		baseURL+"/gateway/trial/stream?ticket="+url.QueryEscape(ticket), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, cookie := range session.client.Jar.Cookies(mustURL(t, baseURL)) {
		streamReq.AddCookie(cookie)
	}
	streamResponse, err := (&http.Client{}).Do(streamReq)
	if err != nil {
		t.Fatalf("open viewer stream: %v", err)
	}
	if streamResponse.StatusCode != http.StatusOK || !strings.Contains(streamResponse.Header.Get("Content-Type"), "text/event-stream") {
		body, _ := io.ReadAll(streamResponse.Body)
		t.Fatalf("viewer stream status=%d type=%q body=%s", streamResponse.StatusCode, streamResponse.Header.Get("Content-Type"), body)
	}
	if err = guest.SendDisplay("candidate north rows"); err != nil {
		t.Fatal(err)
	}
	if err = guest.SendExport([]byte("site,value\nnorth,1\n")); err != nil {
		t.Fatal(err)
	}
	readerSSE := bufio.NewReader(streamResponse.Body)
	events := make(chan string, 16)
	go func() {
		defer close(events)
		for {
			line, readErr := readerSSE.ReadString('\n')
			if readErr != nil {
				return
			}
			if strings.HasPrefix(line, "data: ") {
				events <- strings.TrimSpace(strings.TrimPrefix(line, "data: "))
			}
		}
	}()
	waitEvent := func(needle string) {
		t.Helper()
		deadline := time.After(5 * time.Second)
		for {
			select {
			case raw, ok := <-events:
				if !ok {
					t.Fatalf("viewer stream closed before %q", needle)
				}
				if strings.Contains(raw, needle) {
					return
				}
			case <-deadline:
				t.Fatalf("viewer stream did not emit %q", needle)
			}
		}
	}
	waitEvent("candidate north rows")
	waitEvent("north,1")
	// Same-origin input requires the reviewer cookie and the exact session;
	// cross-session, wrong-cookie and malformed input are refused.
	inputURL := baseURL + "/gateway/trial/input?ticket=" + url.QueryEscape(ticket)
	postInput := func(client *http.Client, payload string) int {
		t.Helper()
		request, err := http.NewRequest(http.MethodPost, inputURL, strings.NewReader(payload))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Content-Type", "application/json")
		response, err := client.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		_ = response.Body.Close()
		return response.StatusCode
	}
	if status := postInput(anon, `{"type":"key","text":"a","session":"`+begin.Session+`"}`); status != http.StatusUnauthorized {
		t.Fatalf("anonymous input status = %d, want 401", status)
	}
	if status := postInput(tom.client, `{"type":"key","text":"a","session":"`+begin.Session+`"}`); status != http.StatusForbidden {
		t.Fatalf("wrong-reviewer input status = %d, want 403", status)
	}
	if status := postInput(session.client, `{"type":"key","text":"a","session":"trial-other"}`); status != http.StatusForbidden {
		t.Fatalf("cross-session input status = %d, want 403", status)
	}
	if status := postInput(session.client, `{"type":"key","text":"a","extra":true,"session":"`+begin.Session+`"}`); status != http.StatusBadRequest {
		t.Fatalf("malformed input status = %d, want 400", status)
	}
	if status := postInput(session.client, `{"type":"input.pointer","x":120,"y":40,"session":"`+begin.Session+`"}`); status != http.StatusOK {
		t.Fatalf("valid pointer input status = %d, want 200", status)
	}
	input, err := guest.ReadInput()
	if err != nil || input.Type != factory.V2TrialFramePointer || input.X != 120 || input.Y != 40 {
		t.Fatalf("guest pointer input: %+v %v", input, err)
	}
	// Ending through the viewer's same-origin route closes the bridge and
	// invalidates the one-time viewer ticket and grant.
	endReq, err := http.NewRequest(http.MethodPost, baseURL+"/gateway/trial/end?ticket="+url.QueryEscape(ticket), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, cookie := range session.client.Jar.Cookies(mustURL(t, baseURL)) {
		endReq.AddCookie(cookie)
	}
	endResponse, err := (&http.Client{}).Do(endReq)
	if err != nil {
		t.Fatal(err)
	}
	endBody, _ := io.ReadAll(endResponse.Body)
	_ = endResponse.Body.Close()
	if endResponse.StatusCode != http.StatusOK {
		t.Fatalf("viewer end status=%d body=%s", endResponse.StatusCode, endBody)
	}
	var ended TrialEndResult
	if err = json.Unmarshal(endBody, &ended); err != nil || ended.Order != "v2-order-1" || ended.Session != begin.Session {
		t.Fatalf("viewer end result: %+v %v", ended, err)
	}
	if _, err = guest.ReadInput(); err == nil {
		t.Fatal("guest channel remained live after reviewer end")
	}
	response, err = session.client.Get(baseURL + "/gateway/trial/session?ticket=" + url.QueryEscape(ticket))
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusForbidden {
		t.Fatalf("ended viewer session status = %d, want 403", response.StatusCode)
	}
	stopStream()
	_ = streamResponse.Body.Close()
}

func mustURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	parsed, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return parsed
}

func TestGatewayTrialBeginRefusesWrongCoordinatorKeyAndReaderRole(t *testing.T) {
	_, gateway, baseURL, coord, pubPath := startTrialViewerGateway(t)
	// A reader cannot acquire trial material even though the session is valid.
	reader := openTestSession(t, gateway, baseURL, operatorPeer(1002), "reader")
	_ = reader
	opClient, err := NewClient(gateway.cfg.Socket)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = opClient.TrialBegin(t.Context(), "v2-order-1", "trial-ana", "", "wrong-role"); err == nil {
		t.Fatal("reader obtained a trial session")
	}
	// A gateway pinned to another coordinator public key refuses signed
	// session material from the coordinator.
	otherPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	badPub := filepath.Join(filepath.Dir(pubPath), "other-coordinator.pem")
	writeRelayPublicKeyFile(t, badPub, otherPub)
	s2 := newGatewayTestSetup(t)
	badGateway := s2.newGateway(t, func(c *Config) {
		c.TrialSocket = coord.socket
		c.CoordinatorPublicKeyFile = badPub
	})
	badBase, _ := startTestGateway(t, badGateway)
	openTestSession(t, badGateway, badBase, operatorPeer(1001), "")
	badClient, err := NewClient(badGateway.cfg.Socket)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = badClient.TrialBegin(t.Context(), "v2-order-1", "trial-ana", "", "wrong-key"); err == nil {
		t.Fatal("gateway accepted trial material signed by another coordinator key")
	}
}

func TestGatewayTrialTrustConfigRequiresOwnerOnlyFiles(t *testing.T) {
	s := newGatewayTestSetup(t)
	pubPath := filepath.Join(s.dir, "loose-coordinator.pem")
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	writeRelayPublicKeyFile(t, pubPath, pub)
	if err = os.Chmod(pubPath, 0644); err != nil {
		t.Fatal(err)
	}
	cfgPath := s.writeConfig(t, func(c *Config) { c.CoordinatorPublicKeyFile = pubPath })
	if _, err = LoadConfig(cfgPath); err == nil {
		t.Fatal("world-readable coordinator public key file was accepted")
	}
	caPath := filepath.Join(s.dir, "bad-ca.pem")
	writeOwnerFile(t, caPath, []byte("not a certificate\n"))
	cfgPath = s.writeConfig(t, func(c *Config) {
		c.CoordinatorPublicKeyFile = ""
		c.TrialRelayCAFile = caPath
	})
	if _, err = LoadConfig(cfgPath); err == nil {
		t.Fatal("unusable trial relay CA file was accepted")
	}
}
