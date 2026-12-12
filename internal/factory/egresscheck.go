package factory

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
)

const (
	// DefaultEgressMarksFile is the host L7 skb->mark configuration read by
	// Cubelet's eBPF datapath and the egress TPROXY init script.
	DefaultEgressMarksFile = "/etc/cubeegress/l7-marks.conf"
	// DefaultEgressStableWrapper lives outside the CubeSandbox install prefix,
	// which the one-click upgrade replaces (including its scripts directory).
	DefaultEgressStableWrapper = "/usr/local/lib/esf/cube-egress-net-init.sh"
	// DefaultEgressLegacyWrapper is the pre-0.8.0 operator path that upgrades
	// delete.
	DefaultEgressLegacyWrapper = "/usr/local/services/cubetoolbox/scripts/cube-egress/esf-net-init.sh"
	// DefaultEgressUnit is the oneshot unit that installs the TPROXY rules.
	DefaultEgressUnit = "cube-sandbox-cube-egress-net.service"

	calicoMarkMask    = 0x000F0000
	tailscaleMarkMask = 0x00FF0000
)

// EgressCheckOptions overrides the host paths and command runner. Empty fields
// use the production defaults; tests inject temporary paths and a fake runner.
type EgressCheckOptions struct {
	MarksFile     string
	StableWrapper string
	LegacyWrapper string
	Unit          string
	Run           func(ctx context.Context, name string, args ...string) ([]byte, error)
}

// EgressReport is the read-only result of the local CubeEgress check.
type EgressReport struct {
	// Checked is false when no local host stack was identified. A warning
	// distinguishes an unavailable inspection from a confirmed absent unit.
	Checked  bool
	Problems []string
	Warnings []string
	Notes    []string
}

type egressMarks struct {
	http, https, mask uint64
}

func runHostCommand(ctx context.Context, name string, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, name, args...).Output()
}

// CheckCubeEgress verifies that this host can actually steer marked sandbox
// traffic into CubeEgress. It is deliberately read-only: the repair is done by
// deploy/cube/cube-egress-configure.sh.
func CheckCubeEgress(ctx context.Context, opts EgressCheckOptions) EgressReport {
	marksFile := firstNonEmpty(opts.MarksFile, DefaultEgressMarksFile)
	stable := firstNonEmpty(opts.StableWrapper, DefaultEgressStableWrapper)
	legacy := firstNonEmpty(opts.LegacyWrapper, DefaultEgressLegacyWrapper)
	unit := firstNonEmpty(opts.Unit, DefaultEgressUnit)
	run := opts.Run
	if run == nil {
		run = runHostCommand
	}
	report := EgressReport{}

	marksData, marksErr := os.ReadFile(marksFile)
	marksMissing := os.IsNotExist(marksErr)
	loadOut, loadErr := run(ctx, "systemctl", "show", "-p", "LoadState", "--value", unit)
	loadState := strings.TrimSpace(string(loadOut))
	if loadErr != nil || loadState == "" {
		report.Warnings = append(report.Warnings, fmt.Sprintf("cannot determine whether %s is installed (LoadState=%q, error=%v)", unit, loadState, loadErr))
		loadState = ""
	}
	if marksMissing && (loadState == "not-found" || loadState == "") {
		// An unknown unit can also appear inactive. Only LoadState proves absence.
		return report
	}
	report.Checked = true

	if marksMissing {
		report.Problems = append(report.Problems, fmt.Sprintf("mark configuration %s is missing; run deploy/cube/cube-egress-configure.sh --apply", marksFile))
		return report
	}
	if marksErr != nil {
		report.Problems = append(report.Problems, fmt.Sprintf("cannot read mark configuration: %v", marksErr))
		return report
	}
	marks, err := parseEgressMarks(marksData)
	if err != nil {
		report.Problems = append(report.Problems, fmt.Sprintf("%s: %v", marksFile, err))
		return report
	}
	report.Warnings = append(report.Warnings, egressMarkWarnings(marks)...)

	if info, err := os.Stat(stable); err == nil {
		if info.Mode()&0o111 == 0 {
			report.Problems = append(report.Problems, fmt.Sprintf("egress wrapper %s is not executable; run deploy/cube/cube-egress-configure.sh --apply", stable))
		}
	} else if _, legacyErr := os.Stat(legacy); legacyErr == nil {
		report.Warnings = append(report.Warnings, fmt.Sprintf("egress wrapper is still at the upgrade-deleted path %s; run deploy/cube/cube-egress-configure.sh --apply to move it to %s", legacy, stable))
	} else {
		report.Problems = append(report.Problems, fmt.Sprintf("egress wrapper is missing at %s and %s; the network unit cannot install rules. Run deploy/cube/cube-egress-configure.sh --apply", stable, legacy))
	}

	if loadState != "" && loadState != "loaded" {
		report.Problems = append(report.Problems, fmt.Sprintf("egress network unit %s load state is %s; run deploy/cube/cube-egress-configure.sh --apply", unit, loadState))
	} else {
		unitOut, unitErr := run(ctx, "systemctl", "is-active", unit)
		unitState := strings.TrimSpace(string(unitOut))
		if unitState == "" || (unitState == "active" && unitErr != nil) {
			report.Warnings = append(report.Warnings, fmt.Sprintf("cannot read %s state (%v); rules not verified", unit, unitErr))
		} else if unitState != "active" {
			report.Problems = append(report.Problems, fmt.Sprintf("egress network unit %s is %s; run deploy/cube/cube-egress-configure.sh --apply", unit, unitState))
		}
	}

	if link, err := run(ctx, "ip", "link", "show", "cube-dev"); err != nil || len(link) == 0 {
		report.Warnings = append(report.Warnings, fmt.Sprintf("cannot verify cube-dev (%v); scoped rules may install on the first sandbox", err))
		return report
	}
	rulesOut, err := run(ctx, "ip", "-4", "rule", "show")
	if err != nil {
		report.Warnings = append(report.Warnings, fmt.Sprintf("cannot read ip rules: %v; scoped rules not verified", err))
		return report
	}
	scoped := scopedEgressRules(string(rulesOut))
	expected := map[string]bool{
		fmt.Sprintf("0x%x/0x%x", marks.http, marks.mask):  true,
		fmt.Sprintf("0x%x/0x%x", marks.https, marks.mask): true,
	}
	if len(scoped) == 0 {
		report.Problems = append(report.Problems, "no scoped egress rules (iif cube-dev lookup 100) are installed; marked sandbox traffic never reaches CubeEgress. Run deploy/cube/cube-egress-configure.sh --apply")
		return report
	}
	if !sameRuleSet(scoped, expected) {
		report.Problems = append(report.Problems, fmt.Sprintf("installed scoped rules %v do not match %s (%v); run deploy/cube/cube-egress-configure.sh --apply", keysOf(scoped), marksFile, keysOf(expected)))
	}
	return report
}

func parseEgressMarks(data []byte) (egressMarks, error) {
	values := map[string]string{}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		values[strings.TrimSpace(key)] = strings.Trim(strings.TrimSpace(value), `"'`)
	}
	parse := func(key string) (uint64, error) {
		raw, ok := values[key]
		if !ok {
			return 0, fmt.Errorf("missing %s", key)
		}
		value, err := strconv.ParseUint(raw, 0, 64)
		if err != nil {
			return 0, fmt.Errorf("%s=%q is not a number", key, raw)
		}
		return value, nil
	}
	http, err := parse("CUBE_L7_MARK_HTTP")
	if err != nil {
		return egressMarks{}, err
	}
	https, err := parse("CUBE_L7_MARK_HTTPS")
	if err != nil {
		return egressMarks{}, err
	}
	mask, err := parse("CUBE_L7_MARK_MASK")
	if err != nil {
		return egressMarks{}, err
	}
	if http == https {
		return egressMarks{}, fmt.Errorf("CUBE_L7_MARK_HTTP must differ from CUBE_L7_MARK_HTTPS")
	}
	if http&^mask != 0 || https&^mask != 0 {
		return egressMarks{}, fmt.Errorf("mark bits must stay inside CUBE_L7_MARK_MASK=0x%x", mask)
	}
	return egressMarks{http: http, https: https, mask: mask}, nil
}

func egressMarkWarnings(marks egressMarks) []string {
	var warnings []string
	if marks.http&calicoMarkMask != 0 || marks.https&calicoMarkMask != 0 {
		warnings = append(warnings, "L7 marks overlap Calico's 0x000F0000 cleared bits; egress interception can fail on this host")
	}
	if marks.http&tailscaleMarkMask != 0 || marks.https&tailscaleMarkMask != 0 {
		warnings = append(warnings, "L7 marks overlap Tailscale's 0x00FF0000 bits; egress interception can fail on this host")
	}
	return warnings
}

func scopedEgressRules(output string) map[string]bool {
	rules := map[string]bool{}
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		var mark, device, table string
		for i := 0; i+1 < len(fields); i++ {
			switch fields[i] {
			case "fwmark":
				mark = strings.TrimSuffix(fields[i+1], ",")
			case "iif":
				device = fields[i+1]
			case "lookup":
				table = fields[i+1]
			}
		}
		if device == "cube-dev" && table == "100" && mark != "" {
			rules[mark] = true
		}
	}
	return rules
}

func sameRuleSet(got, want map[string]bool) bool {
	if len(got) != len(want) {
		return false
	}
	for key := range want {
		if !got[key] {
			return false
		}
	}
	return true
}

func keysOf(set map[string]bool) []string {
	keys := make([]string, 0, len(set))
	for key := range set {
		keys = append(keys, key)
	}
	return keys
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}
