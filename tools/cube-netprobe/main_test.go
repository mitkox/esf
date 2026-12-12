package main

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	cubesandbox "github.com/tencentcloud/CubeSandbox/sdk/go"
)

// Model the SDK process response without invoking curl or reaching the internet.
func probeResponse(w http.ResponseWriter, result cubesandbox.CommandResult) {
	w.Header().Set("Content-Type", "application/connect+json")
	emit := func(flags byte, data string) {
		header := binary.BigEndian.AppendUint32([]byte{flags}, uint32(len(data)))
		_, _ = w.Write(append(header, data...))
	}
	emit(0, `{"event":{"start":{"pid":123}}}`)
	emit(0, fmt.Sprintf(`{"event":{"data":{"stdout":%q}}}`, base64.StdEncoding.EncodeToString([]byte(result.Stdout))))
	emit(0, fmt.Sprintf(`{"event":{"end":{"exitCode":%d,"exited":true,"status":"exited"}}}`, result.ExitCode))
	emit(2, "{}")
}

func TestProbeScenario(t *testing.T) {
	open := cubesandbox.CommandResult{Stdout: "200 0.001000"}
	closed := cubesandbox.CommandResult{Stdout: "000 0.000000", ExitCode: 7}
	for _, tc := range []struct {
		name          string
		before, after cubesandbox.CommandResult
		fault         string
		wantErr       string
		wantOpen      bool
	}{
		{"open to denied", open, closed, "", "", false},
		{"already closed", closed, closed, "", "before", false},
		{"HTTP 403 is reachable", open, cubesandbox.CommandResult{Stdout: "403 0.001000"}, "", "", true},
		{"failed tool", open, cubesandbox.CommandResult{ExitCode: 127}, "", "inconclusive", false},
		{"TLS failure", open, cubesandbox.CommandResult{Stdout: "000 0.001000", ExitCode: 60}, "", "inconclusive", false},
		{"timeout after connect", open, cubesandbox.CommandResult{Stdout: "000 0.001000", ExitCode: 28}, "", "inconclusive", false},
		{"update failure", open, closed, "update", "runtime network update", false},
		{"cancelled", open, closed, "cancel", "canceled", false},
		{"kill failure", open, closed, "kill", "destroy", false},
		{"same count with leaked VM", open, closed, "leak", "still listed", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var mu sync.Mutex
			var baseline, updated, killed, listed bool
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				switch r.Method + " " + r.URL.Path {
				case "GET /sandboxes":
					listed = killed
					if killed && tc.fault == "leak" {
						io.WriteString(w, `[{"sandboxID":"owned"}]`)
					} else {
						io.WriteString(w, `[{"sandboxID":"other"}]`)
					}
				case "POST /sandboxes":
					io.WriteString(w, `{"sandboxID":"owned"}`)
				case "POST /process.Process/Start":
					body, _ := io.ReadAll(r.Body)
					if !strings.Contains(r.Host, "-owned.") {
						t.Errorf("probe used unexpected VM %q", r.Host)
					}
					switch {
					case !strings.Contains(string(body), "example.com"):
						probeResponse(w, open)
					case !updated:
						baseline = true
						probeResponse(w, tc.before)
					default:
						probeResponse(w, tc.after)
					}
				case "PUT /sandboxes/owned/network":
					updated = true
					if tc.fault == "cancel" {
						cancel()
					}
					if tc.fault == "update" {
						http.Error(w, "failed to update", http.StatusConflict)
						return
					}
					w.WriteHeader(http.StatusNoContent)
				case "DELETE /sandboxes/owned":
					killed = true
					if tc.fault == "kill" {
						http.Error(w, "failed to destroy", http.StatusConflict)
						return
					}
					w.WriteHeader(http.StatusNoContent)
				default:
					t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			defer server.Close()
			addr := server.Listener.Addr().(*net.TCPAddr)
			client := cubesandbox.NewClient(cubesandbox.Config{
				APIURL: server.URL, TemplateID: "test", ProxyNodeIP: addr.IP.String(), ProxyPortHTTP: addr.Port,
			})
			defer client.Close()
			update := &cubesandbox.UpdateNetworkOptions{AllowInternetAccess: boolPtr(false)}
			host, internet, id, err := probeScenario(ctx, client, cubesandbox.CreateOptions{}, update, "192.0.2.1", "8080", "192.0.2.2")
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Errorf("got %v, want %q", err, tc.wantErr)
				}
			} else if err != nil || !host || internet != tc.wantOpen {
				t.Errorf("host=%t internet=%t err=%v", host, internet, err)
			}
			mu.Lock()
			defer mu.Unlock()
			if id != "owned" || !baseline || updated != (tc.before == open) || !killed || !listed {
				t.Fatalf("id=%s baseline=%t updated=%t killed=%t listed after kill=%t", id, baseline, updated, killed, listed)
			}
		})
	}
}
