package ordertest

import (
	"context"
	"os/exec"
	"runtime"
	"slices"
	"strings"
)

// LocalCommand runs a guest command in a test directory. On macOS, translate
// the Linux image's utility names and flags in fixed shell scripts only.
// Never rewrite Git arguments, file names or the contents under test.
func LocalCommand(ctx context.Context, args []string) *exec.Cmd {
	if runtime.GOOS == "darwin" {
		i := 0
		if args[0] == "env" {
			i = 1
			for i < len(args) && (args[i] == "-i" || strings.Contains(args[i], "=")) {
				i++
			}
		}
		if i+2 < len(args) && args[i] == "sh" && args[i+1] == "-ec" {
			args = slices.Clone(args)
			args[i+2] = strings.NewReplacer(
				"sha256sum <", "shasum -a 256 <",
				"stat -c %s", "stat -f %z",
				"-print -quit", "-print",
			).Replace(args[i+2])
		}
	}
	return exec.CommandContext(ctx, args[0], args[1:]...)
}
