package factory

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type fakeEgressRunner map[string]string

func (f fakeEgressRunner) run(_ context.Context, name string, args ...string) ([]byte, error) {
	key := name + " " + strings.Join(args, " ")
	if out, ok := f[key]; ok {
		return []byte(out), nil
	}
	return nil, errors.New("command not found: " + key)
}

func writeEgressFile(t *testing.T, dir, name, body string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func writeEgressExecutable(t *testing.T, dir, name, body string) string {
	t.Helper()
	path := writeEgressFile(t, dir, name, body)
	if err := os.Chmod(path, 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func healthyEgressOptions(t *testing.T, dir string) EgressCheckOptions {
	t.Helper()
	return EgressCheckOptions{
		MarksFile:     writeEgressFile(t, dir, "l7-marks.conf", "CUBE_L7_MARK_HTTP=0xCE000000\nCUBE_L7_MARK_HTTPS=0xCF000000\nCUBE_L7_MARK_MASK=0xFF000000\n"),
		StableWrapper: writeEgressExecutable(t, dir, "stable-init.sh", "#!/bin/sh\n"),
		LegacyWrapper: filepath.Join(dir, "legacy-init.sh"),
		Run: fakeEgressRunner{
			"systemctl show -p LoadState --value cube-sandbox-cube-egress-net.service": "loaded\n",
			"systemctl is-active cube-sandbox-cube-egress-net.service":                 "active\n",
			"ip link show cube-dev": "2: cube-dev: <BROADCAST> mtu 1500\n",
			"ip -4 rule show": "5208: from all fwmark 0xcf000000/0xff000000 iif cube-dev lookup 100\n" +
				"5209: from all fwmark 0xce000000/0xff000000 iif cube-dev lookup 100\n",
		}.run,
	}
}

func TestCheckCubeEgressHealthyHost(t *testing.T) {
	report := CheckCubeEgress(context.Background(), healthyEgressOptions(t, t.TempDir()))
	if !report.Checked {
		t.Fatal("expected a checked host")
	}
	if len(report.Problems) != 0 {
		t.Fatalf("problems = %v", report.Problems)
	}
}

func TestCheckCubeEgressDetectsTheUpgradeRegression(t *testing.T) {
	dir := t.TempDir()
	report := CheckCubeEgress(context.Background(), EgressCheckOptions{
		MarksFile:     writeEgressFile(t, dir, "l7-marks.conf", "CUBE_L7_MARK_HTTP=0xCE010000\nCUBE_L7_MARK_HTTPS=0xCE020000\nCUBE_L7_MARK_MASK=0xFFFF0000\n"),
		StableWrapper: filepath.Join(dir, "missing-stable.sh"),
		LegacyWrapper: filepath.Join(dir, "missing-legacy.sh"),
		Run: fakeEgressRunner{
			"systemctl show -p LoadState --value cube-sandbox-cube-egress-net.service": "loaded\n",
			"systemctl is-active cube-sandbox-cube-egress-net.service":                 "failed\n",
			"ip link show cube-dev": "2: cube-dev: <BROADCAST> mtu 1500\n",
			"ip -4 rule show":       "",
		}.run,
	})
	if !report.Checked {
		t.Fatal("expected a checked host")
	}
	joined := strings.Join(report.Problems, "\n")
	for _, want := range []string{"wrapper", "cube-sandbox-cube-egress-net", "rule"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("problems missing %q: %v", want, report.Problems)
		}
	}
	if len(report.Warnings) == 0 {
		t.Fatal("expected a mark-collision warning for the vendor defaults")
	}
}

func TestCheckCubeEgressSkipsHostsWithoutTheStack(t *testing.T) {
	report := CheckCubeEgress(context.Background(), EgressCheckOptions{
		MarksFile:     filepath.Join(t.TempDir(), "absent.conf"),
		StableWrapper: filepath.Join(t.TempDir(), "absent.sh"),
		LegacyWrapper: filepath.Join(t.TempDir(), "absent-legacy.sh"),
		// An ordinary systemd machine prints "inactive" for an unknown unit;
		// LoadState is what proves the unit is absent.
		Run: fakeEgressRunner{
			"systemctl show -p LoadState --value cube-sandbox-cube-egress-net.service": "not-found\n",
			"systemctl is-active cube-sandbox-cube-egress-net.service":                 "inactive\n",
		}.run,
	})
	if report.Checked {
		t.Fatalf("expected the check to be skipped, got %+v", report)
	}
}

func TestCheckCubeEgressDetectsRuleMarkMismatch(t *testing.T) {
	opts := healthyEgressOptions(t, t.TempDir())
	opts.Run = fakeEgressRunner{
		"systemctl show -p LoadState --value cube-sandbox-cube-egress-net.service": "loaded\n",
		"systemctl is-active cube-sandbox-cube-egress-net.service":                 "active\n",
		"ip link show cube-dev": "2: cube-dev: <BROADCAST> mtu 1500\n",
		"ip -4 rule show": "5208: from all fwmark 0xce010000/0xffff0000 iif cube-dev lookup 100\n" +
			"5209: from all fwmark 0xce020000/0xffff0000 iif cube-dev lookup 100\n",
	}.run
	report := CheckCubeEgress(context.Background(), opts)
	if !report.Checked {
		t.Fatal("expected a checked host")
	}
	if !strings.Contains(strings.Join(report.Problems, "\n"), "do not match") {
		t.Fatalf("problems = %v", report.Problems)
	}
}
