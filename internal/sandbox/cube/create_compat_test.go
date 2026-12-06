package cube

import (
	"testing"

	cubesandbox "github.com/tencentcloud/CubeSandbox/sdk/go"
)

func TestApplyCreateCompatibilitySendsSnakeCaseDenial(t *testing.T) {
	deny := false
	opts := ApplyCreateCompatibility(cubesandbox.CreateOptions{AllowInternetAccess: &deny})
	if opts.AllowInternetAccess == nil || *opts.AllowInternetAccess {
		t.Fatalf("camelCase denial changed: %#v", opts.AllowInternetAccess)
	}
	if got, ok := opts.Extra["allow_internet_access"]; !ok || got != false {
		t.Fatalf("snake_case alias = %#v, want false", got)
	}
}

func TestApplyCreateCompatibilityLeavesOpenOrUnsetCreateAlone(t *testing.T) {
	allow := true
	for _, opts := range []cubesandbox.CreateOptions{{}, {AllowInternetAccess: &allow}} {
		got := ApplyCreateCompatibility(opts)
		if _, found := got.Extra["allow_internet_access"]; found {
			t.Fatalf("unexpected alias for %#v", opts)
		}
	}
}

func TestApplyCreateCompatibilityPreservesExtra(t *testing.T) {
	deny := false
	opts := ApplyCreateCompatibility(cubesandbox.CreateOptions{
		AllowInternetAccess: &deny,
		Extra:               map[string]any{"operator": "value"},
	})
	if opts.Extra["operator"] != "value" {
		t.Fatalf("existing Extra lost: %#v", opts.Extra)
	}
	if opts.Extra["allow_internet_access"] != false {
		t.Fatalf("alias missing: %#v", opts.Extra)
	}
}
