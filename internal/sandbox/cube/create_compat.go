package cube

import (
	"maps"

	cubesandbox "github.com/tencentcloud/CubeSandbox/sdk/go"
)

// ApplyCreateCompatibility adds the snake_case internet-denial alias that the
// CubeAPI v1 create endpoint decodes.
//
// The 0.8.0 Go SDK sends only camelCase "allowInternetAccess" on create, while
// the v1 create model reads "allow_internet_access" only; the field is dropped
// and CubeMaster falls back to the deployment default (internet allowed). The
// update model accepts both spellings, which is why runtime denial works.
//
// Send the alias unconditionally: a future server that reads camelCase ignores
// the extra key, and omitting it silently opens a denied sandbox.
func ApplyCreateCompatibility(opts cubesandbox.CreateOptions) cubesandbox.CreateOptions {
	if opts.AllowInternetAccess == nil || *opts.AllowInternetAccess {
		return opts
	}
	opts.Extra = maps.Clone(opts.Extra)
	if opts.Extra == nil {
		opts.Extra = make(map[string]any)
	}
	opts.Extra["allow_internet_access"] = false
	return opts
}
