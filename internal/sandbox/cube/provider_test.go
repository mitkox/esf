package cube

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/mitkox/esf/internal/sandbox"
)

func TestCubeNetworkRulesPreserveCredentialPolicy(t *testing.T) {
	rules := cubeNetworkRules([]sandbox.NetworkRule{{
		Name: "model",
		Match: sandbox.NetworkMatch{
			Scheme: "https", Host: "api.example.com", SNI: "api.example.com",
			Method: []string{"POST"}, Path: "/v1/*", Port: 8443,
		},
		Action: sandbox.NetworkAction{
			Allow: true, Audit: "metadata",
			Inject: []sandbox.HeaderInjection{{Header: "Authorization", Secret: "secret", Format: "Bearer ${SECRET}"}},
		},
	}})
	if len(rules) != 1 {
		t.Fatalf("rules = %d", len(rules))
	}
	got := rules[0]
	if got.Match.Host != "api.example.com" || got.Match.Port != 8443 || got.Match.Path != "/v1/*" {
		t.Fatalf("match = %+v", got.Match)
	}
	if len(got.Action.Inject) != 1 || got.Action.Inject[0].Secret != "secret" || got.Action.Inject[0].Format != "Bearer ${SECRET}" {
		t.Fatalf("inject = %+v", got.Action.Inject)
	}
}

// A trial browser may reach only its allowlisted relay. The policy must deny
// public egress explicitly because a nil AllowInternet keeps the deployment
// default, and ambiguous strings must not become extra destinations.
func TestRelayNetworkClosesTrialEgress(t *testing.T) {
	network, err := RelayNetwork("relay.internal:9443")
	if err != nil {
		t.Fatal(err)
	}
	if network.AllowsInternet() || network.AllowInternet == nil || *network.AllowInternet {
		t.Fatalf("trial relay network leaves public egress open: %+v", network)
	}
	if len(network.AllowOut) != 1 || network.AllowOut[0] != "relay.internal:9443" {
		t.Fatalf("trial relay destinations = %v", network.AllowOut)
	}
	if len(network.DenyOut) != 0 || len(network.Rules) != 0 {
		t.Fatalf("trial relay network carries unrelated policy: %+v", network)
	}
	for _, bad := range []string{
		"", " relay.internal:9443", "https://relay.internal:9443", "relay.internal",
		"relay.internal:0", "relay.internal:65536", "relay.internal:443/path",
		"*:443", "user@relay.internal:443", "relay.internal:https",
	} {
		if _, err := RelayNetwork(bad); !errors.Is(err, ErrInvalidSpec) {
			t.Fatalf("RelayNetwork(%q) = %v, want ErrInvalidSpec", bad, err)
		}
	}
}

// The V2 creation guard must refuse before the provider sends anything to the
// Cube API, so a candidate that skips admission cannot start a guest.
func TestCreateGuardRefusesBeforeProviderCall(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"sandboxID":"test-sandbox","templateID":"test-template"}`))
	}))
	defer server.Close()
	provider, err := New(Config{APIURL: server.URL, TemplateID: "test-template", ProxyNodeIP: "127.0.0.1", ProxyPortHTTP: 80},
		WithCreateGuard(func(context.Context, sandbox.Spec) error {
			return errors.New("first-use claim required")
		}))
	if err != nil {
		t.Fatal(err)
	}
	defer provider.Close()
	if _, err = provider.Create(context.Background(), sandbox.Spec{}); err == nil {
		t.Fatal("Create bypassed the admission guard")
	}
	if requests.Load() != 0 {
		t.Fatalf("provider called the Cube API %d times despite the refused guard", requests.Load())
	}
}
