package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mitkox/esf/internal/factory"
	"github.com/mitkox/esf/internal/identity"
)

func writeIdentityCLIToken(t *testing.T, dir, name, value string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(value+"\n"), 0o600); err != nil {
		t.Fatalf("write token: %v", err)
	}
	return path
}

func identityCLIFixture(t *testing.T) (factory.Config, map[identity.Role]string, map[identity.Role]string) {
	t.Helper()
	dir := t.TempDir()
	tokens := map[identity.Role]string{
		identity.RoleOperator: "operator-cli-token-" + strings.Repeat("a", 32),
		identity.RolePipeline: "pipeline-cli-token-" + strings.Repeat("b", 32),
		identity.RoleReadOnly: "readonly-cli-token-" + strings.Repeat("c", 32),
	}
	paths := map[identity.Role]string{
		identity.RoleOperator: writeIdentityCLIToken(t, dir, "operator.token", tokens[identity.RoleOperator]),
		identity.RolePipeline: writeIdentityCLIToken(t, dir, "pipeline.token", tokens[identity.RolePipeline]),
		identity.RoleReadOnly: writeIdentityCLIToken(t, dir, "read-only.token", tokens[identity.RoleReadOnly]),
	}
	cfg := factory.Config{Identity: factory.IdentityConfig{
		Enabled:           true,
		OperatorTokenFile: paths[identity.RoleOperator],
		PipelineTokenFile: paths[identity.RolePipeline],
		ReadOnlyTokenFile: paths[identity.RoleReadOnly],
		AutomationSponsor: "platform-owner@example.org",
	}}
	return cfg, tokens, paths
}

func TestIdentityReportReportsRolesWithoutTokenValues(t *testing.T) {
	t.Parallel()
	cfg, tokens, paths := identityCLIFixture(t)
	report := identityReportFor(cfg)
	if !report.Enabled || !report.valid() {
		t.Fatalf("report = %+v", report)
	}
	if report.AutomationSponsor != "platform-owner@example.org" || !report.SponsorValid {
		t.Fatalf("sponsor = %q valid=%v", report.AutomationSponsor, report.SponsorValid)
	}
	if len(report.Roles) != len(identity.Roles()) {
		t.Fatalf("roles = %d, want %d", len(report.Roles), len(identity.Roles()))
	}
	for _, role := range report.Roles {
		if !role.Valid || role.Problem != "" {
			t.Fatalf("role %q = %+v", role.Role, role)
		}
		if role.TokenFile != paths[identity.Role(role.Role)] {
			t.Fatalf("role %q path = %q", role.Role, role.TokenFile)
		}
	}
	data, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	for role, token := range tokens {
		if strings.Contains(string(data), token) {
			t.Fatalf("identity report leaked the %s token", role)
		}
	}
}

func TestIdentityDoctorFailsClosedOnMissingConfiguredFile(t *testing.T) {
	t.Parallel()
	cfg, tokens, paths := identityCLIFixture(t)
	if err := os.Remove(paths[identity.RolePipeline]); err != nil {
		t.Fatal(err)
	}
	check := identityDoctorCheck(cfg)
	if check.Name != "identity" || check.Status != "fail" {
		t.Fatalf("doctor check = %+v, want a failed identity check", check)
	}
	if !strings.Contains(check.Detail, "pipeline") || !strings.Contains(check.Detail, paths[identity.RolePipeline]) {
		t.Fatalf("doctor detail does not name the invalid role and path: %q", check.Detail)
	}
	for role, token := range tokens {
		if strings.Contains(check.Detail, token) {
			t.Fatalf("doctor detail leaked the %s token", role)
		}
	}
	if report := identityReportFor(cfg); report.valid() {
		t.Fatal("an incomplete identity configuration reported valid")
	}
}

func TestIdentityDoctorDisabledAndValid(t *testing.T) {
	t.Parallel()
	disabled := identityDoctorCheck(factory.Config{})
	if disabled.Status != "skipped" {
		t.Fatalf("disabled identity check = %+v", disabled)
	}
	if report := identityReportFor(factory.Config{}); !report.valid() || report.Enabled {
		t.Fatalf("disabled report = %+v", report)
	}

	cfg, _, _ := identityCLIFixture(t)
	valid := identityDoctorCheck(cfg)
	if valid.Status != "ok" {
		t.Fatalf("valid identity check = %+v", valid)
	}
	if !strings.Contains(valid.Detail, "operator") || !strings.Contains(valid.Detail, "automation_sponsor") {
		t.Fatalf("valid doctor detail does not report the roles and sponsor: %q", valid.Detail)
	}
}

func writeIdentityCLIConfig(t *testing.T, dir string, cfg factory.IdentityConfig) string {
	t.Helper()
	path := filepath.Join(dir, "factory.toml")
	body := fmt.Sprintf(`[identity]
enabled              = true
operator_token_file  = %q
pipeline_token_file  = %q
read_only_token_file = %q
automation_sponsor   = %q
`, cfg.OperatorTokenFile, cfg.PipelineTokenFile, cfg.ReadOnlyTokenFile, cfg.AutomationSponsor)
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func executeFactoryCommand(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var output bytes.Buffer
	root := rootCommand()
	root.SetOut(&output)
	root.SetErr(&output)
	root.SetArgs(args)
	err := root.Execute()
	return output.String(), err
}

func TestIdentityStatusCommandNeverPrintsTokenValues(t *testing.T) {
	cfg, tokens, paths := identityCLIFixture(t)
	dir := t.TempDir()
	configPath := writeIdentityCLIConfig(t, dir, cfg.Identity)

	output, err := executeFactoryCommand(t, "--config", configPath, "identity", "status")
	if err != nil {
		t.Fatalf("identity status: %v\n%s", err, output)
	}
	for _, want := range []string{"operator", "pipeline", "read-only", "automation sponsor", paths[identity.RoleOperator]} {
		if !strings.Contains(output, want) {
			t.Fatalf("identity status output does not contain %q:\n%s", want, output)
		}
	}
	for role, token := range tokens {
		if strings.Contains(output, token) {
			t.Fatalf("identity status printed the %s token", role)
		}
	}
}

func TestIdentityStatusCommandFailsClosedAndStillPrintsNoValues(t *testing.T) {
	cfg, tokens, paths := identityCLIFixture(t)
	dir := t.TempDir()
	configPath := writeIdentityCLIConfig(t, dir, cfg.Identity)
	if err := os.Remove(paths[identity.RoleReadOnly]); err != nil {
		t.Fatal(err)
	}

	output, err := executeFactoryCommand(t, "--config", configPath, "identity", "status")
	if err == nil {
		t.Fatalf("identity status accepted a missing token file:\n%s", output)
	}
	if !strings.Contains(output, "[FAIL]") || !strings.Contains(output, paths[identity.RoleReadOnly]) {
		t.Fatalf("identity status did not report the invalid role and path:\n%s", output)
	}
	for role, token := range tokens {
		if strings.Contains(output, token) {
			t.Fatalf("identity status printed the %s token", role)
		}
	}
}

func TestIdentityStatusCommandDisabledNeedsNoFiles(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "factory.toml")
	if err := os.WriteFile(path, []byte("schema_version = 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	output, err := executeFactoryCommand(t, "--config", path, "identity", "status")
	if err != nil {
		t.Fatalf("identity status: %v\n%s", err, output)
	}
	if !strings.Contains(output, "disabled") {
		t.Fatalf("identity status did not report the disabled section:\n%s", output)
	}
}

// TestDoctorFailsClosedOnMissingIdentityTokenFile exercises the structured
// doctor wiring end to end: a configured identity file that cannot be read must
// fail the run of `factory doctor`, not just `identity status`.
func TestDoctorFailsClosedOnMissingIdentityTokenFile(t *testing.T) {
	t.Setenv("CUBE_API_URL", "http://127.0.0.1:4000")
	t.Setenv("CUBE_TEMPLATE_ID", "tpl-test")

	cfg, _, paths := identityCLIFixture(t)
	if err := os.Remove(paths[identity.RolePipeline]); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	configPath := filepath.Join(dir, "factory.toml")
	body := fmt.Sprintf(`schema_version = 1

[hardening]
acknowledge_open_egress = true

[identity]
enabled              = true
operator_token_file  = %q
pipeline_token_file  = %q
read_only_token_file = %q
automation_sponsor   = %q
`, cfg.Identity.OperatorTokenFile, cfg.Identity.PipelineTokenFile, cfg.Identity.ReadOnlyTokenFile, cfg.Identity.AutomationSponsor)
	if err := os.WriteFile(configPath, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	err := runStructuredDoctor(context.Background(), configPath, "", "", true)
	if err == nil {
		t.Fatal("factory doctor passed with a missing configured identity token file")
	}
	if !strings.Contains(err.Error(), "failed checks") {
		t.Fatalf("doctor error = %v", err)
	}
}
