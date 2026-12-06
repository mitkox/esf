package cube

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/mitkox/esf/internal/sandbox"
)

// The 0.8.0 create API reads allowInternetAccess directly. This asserts the
// provider path still sends the camelCase denial field and never the legacy
// snake_case alias that the removed 0.7.x shim used to add.
func TestCreateSendsCamelCaseInternetDenial(t *testing.T) {
	payloads := make(chan map[string]any, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload map[string]any
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		payloads <- payload
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"sandboxID":"test-sandbox","templateID":"test-template"}`))
	}))
	defer server.Close()

	p, err := New(Config{APIURL: server.URL, TemplateID: "test-template", ProxyNodeIP: "127.0.0.1", ProxyPortHTTP: 80})
	if err != nil {
		t.Fatalf("new provider: %v", err)
	}
	deny := false
	if _, err := p.Create(context.Background(), sandbox.Spec{
		Network: sandbox.Network{AllowInternet: &deny},
	}); err != nil {
		t.Fatalf("create: %v", err)
	}

	payload := <-payloads
	if allowed, ok := payload["allowInternetAccess"].(bool); !ok || allowed {
		t.Fatalf("allowInternetAccess = %#v, want false", payload["allowInternetAccess"])
	}
	// CubeAPI v1's create decoder reads only the snake_case spelling; without
	// this alias the denial is dropped and the sandbox keeps public egress.
	if denied, ok := payload["allow_internet_access"].(bool); !ok || denied {
		t.Fatalf("allow_internet_access = %#v, want false", payload["allow_internet_access"])
	}
}
