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

func TestGuestNetworkValidatesAllowListAtHostGranularity(t *testing.T) {
	network, err := GuestNetwork([]string{"candidate.lab.example:8443", "keycloak.lab.example:443", "db.lab.example:5432", "relay.lab.example:7443"})
	if err != nil {
		t.Fatalf("valid guest network refused: %v", err)
	}
	if network.AllowsInternet() || network.AllowInternet == nil || *network.AllowInternet {
		t.Fatalf("guest network leaves public egress open: %+v", network)
	}
	if len(network.AllowOut) != 4 || network.AllowOut[0] != "candidate.lab.example:8443" {
		t.Fatalf("guest destinations = %v", network.AllowOut)
	}
	// Two ports on one host are valid entries (the power profile lists proxy
	// and relay ports on the same host); both normalize to one host key.
	if hosts, err := AllowOutHosts([]string{"192.168.0.16:80", "192.168.0.16:7443"}); err != nil || len(hosts) != 1 || hosts[0] != "192.168.0.16/32" {
		t.Fatalf("host normalization = %v %v", hosts, err)
	}
	for _, bad := range [][]string{
		nil, {},
		{"*"},
		{"*.lab.example:443"},
		{"0.0.0.0/0"},
		{"::/0"},
		{"0.0.0.0"},
		{"https://candidate.lab.example:8443"},
		{"candidate.lab.example:8443/path"},
		{"user@candidate.lab.example:443"},
		{"candidate.lab.example:0"},
		{"candidate.lab.example:65536"},
		{"candidate.lab.example:https"},
		{"candidate.lab.example:443", "candidate.lab.example:443"},
		{"bad host:443"},
	} {
		if _, err := GuestNetwork(bad); !errors.Is(err, ErrInvalidSpec) {
			t.Fatalf("GuestNetwork(%v) = %v, want ErrInvalidSpec", bad, err)
		}
	}
}

func TestAllowOutOverlapDetectsSharedHostAndCIDRContainment(t *testing.T) {
	overlap, err := AllowOutOverlap(
		[]string{"candidate.lab.example:8443", "192.168.0.16:7443"},
		[]string{"fixture.lab.example:8080", "192.168.0.16:80"},
	)
	if err != nil || len(overlap) != 1 || overlap[0] != "192.168.0.16/32" {
		t.Fatalf("shared-host overlap = %v %v", overlap, err)
	}
	if overlap, err = AllowOutOverlap([]string{"candidate.lab.example:8443"}, []string{"fixture.lab.example:8080"}); err != nil || len(overlap) != 0 {
		t.Fatalf("distinct hosts reported overlap = %v %v", overlap, err)
	}
	if overlap, err = AllowOutOverlap([]string{"10.0.0.0/24"}, []string{"10.0.0.7:5432"}); err != nil || len(overlap) != 1 {
		t.Fatalf("CIDR containment overlap = %v %v", overlap, err)
	}
}

func TestAllowOutIPv6KeysNormalizeAndDetectCIDRContainment(t *testing.T) {
	hosts, err := AllowOutHosts([]string{"[::1]:80", "::1", "::1/128"})
	if err != nil || len(hosts) != 1 || hosts[0] != "::1/128" {
		t.Fatalf("IPv6 host normalization = %v %v", hosts, err)
	}
	for _, right := range []string{"::1", "[::1]:9443", "::1/128", "2001:db8::/32", "fd00::/64"} {
		overlap, err := AllowOutOverlap([]string{"[::1]:80"}, []string{right})
		if err != nil {
			t.Fatalf("IPv6 overlap with %q: %v", right, err)
		}
		want := right == "::1" || right == "[::1]:9443" || right == "::1/128"
		if (len(overlap) > 0) != want {
			t.Fatalf("IPv6 overlap with %q = %v, want overlap=%v", right, overlap, want)
		}
	}
	if overlap, err := AllowOutOverlap([]string{"fd00::/64"}, []string{"fd00::1:1"}); err != nil || len(overlap) != 1 {
		t.Fatalf("IPv6 host inside broader CIDR = %v %v", overlap, err)
	}
	if overlap, err := AllowOutOverlap([]string{"2001:db8::/32"}, []string{"2001:db8::1:1"}); err != nil || len(overlap) != 1 {
		t.Fatalf("IPv6 host inside documentation CIDR = %v %v", overlap, err)
	}
	// Exact duplicates fail ValidateAllowOut; two spellings of one IPv6 host
	// on different ports stay valid and compare as one host-granular rule.
	if err := ValidateAllowOut([]string{"::1", "::1"}); err == nil {
		t.Fatal("exact duplicate IPv6 destination accepted")
	}
	if err := ValidateAllowOut([]string{"::1", "[::1]:80"}); err != nil {
		t.Fatalf("two spellings of one IPv6 host refused: %v", err)
	}
	if err := ValidateAllowOut([]string{"fd00::/64", "fd00::/64"}); err == nil {
		t.Fatal("exact duplicate IPv6 CIDR accepted")
	}
}
