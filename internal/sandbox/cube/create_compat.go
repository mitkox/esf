package cube

import (
	"maps"

	cubesandbox "github.com/tencentcloud/CubeSandbox/sdk/go"
)

// ApplyCreateCompatibility preserves the two-key denial contract on create.
// The SDK changed from camelCase in 0.8 to snake_case in 0.9. Explicitly
// deny both so a mixed-version deployment cannot inherit open egress.
func ApplyCreateCompatibility(opts cubesandbox.CreateOptions) cubesandbox.CreateOptions {
	if opts.AllowInternetAccess == nil || *opts.AllowInternetAccess {
		return opts
	}
	opts.Extra = maps.Clone(opts.Extra)
	if opts.Extra == nil {
		opts.Extra = make(map[string]any)
	}
	opts.Extra["allow_internet_access"] = false
	opts.Extra["allowInternetAccess"] = false
	return opts
}
