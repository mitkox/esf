package cube

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/mitkox/esf/internal/sandbox"
)

// Both spellings must survive SDK serialization across the 0.8 to 0.9 upgrade.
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

func TestCreateUsesReturnedTemplate(t *testing.T) {
	for _, reported := range []string{"", "other"} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]string{"sandboxID": "test-sandbox", "templateID": reported})
		}))
		t.Cleanup(server.Close)
		p, err := New(Config{APIURL: server.URL, TemplateID: "approved", ProxyNodeIP: "127.0.0.1", ProxyPortHTTP: 80})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = p.Close() })
		sb, err := p.Create(t.Context(), sandbox.Spec{})
		if err == nil && sb.Template() != reported {
			t.Fatalf("reported template %q, got %q", reported, sb.Template())
		}
	}
}
