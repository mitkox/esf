package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mitkox/esf/internal/factory"
)

func TestProductionDoctorChecksWorkerDeploymentAndUnavailableEgress(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	t.Setenv("FACTORY_DATA_DIR", dir)
	t.Setenv("TEMPORAL_TASK_QUEUE", "")
	t.Setenv("ESF_EXPECT_LIFECYCLE_ENABLED", "true")
	t.Setenv("ESF_EXPECT_TASK_QUEUE", "factory")
	t.Setenv("ESF_EXPECT_LIFECYCLE_TASK_QUEUE", "factory-lifecycle")
	config := filepath.Join(dir, "factory.toml")
	if err := os.WriteFile(config, []byte(factory.ExampleConfig()), 0o600); err != nil {
		t.Fatal(err)
	}
	output, err := os.CreateTemp(dir, "doctor")
	if err != nil {
		t.Fatal(err)
	}
	defer output.Close()
	func() {
		stdout := os.Stdout
		os.Stdout = output
		defer func() { os.Stdout = stdout }()
		err = runStructuredDoctor(t.Context(), config, "production", "json", true)
	}()
	if _, seekErr := output.Seek(0, 0); seekErr != nil {
		t.Fatal(seekErr)
	}
	var result struct {
		Checks []doctorCheck
		Passed bool
	}
	if decodeErr := json.NewDecoder(output).Decode(&result); decodeErr != nil {
		t.Fatalf("decode doctor report: %v (doctor error %v)", decodeErr, err)
	}
	checks := map[string]doctorCheck{}
	for _, check := range result.Checks {
		checks[check.Name] = check
	}
	if check := checks["worker_deployment"]; err == nil || result.Passed || check.Status != "fail" || !strings.Contains(check.Detail, "lifecycle.enabled") {
		t.Errorf("doctor missed stale deployment: %+v", result)
	}
	if check := checks["cube_egress"]; check.Status != "unknown" || check.Detail == "" {
		t.Errorf("missing local inspection tools must leave egress unknown: %+v", result)
	}
}

func TestProductionDoctorCubeEgressStatus(t *testing.T) {
	for _, tc := range []struct {
		name   string
		report factory.EgressReport
		status string
	}{
		{"verified rules", factory.EgressReport{Checked: true}, "ok"},
		{"no local stack", factory.EgressReport{}, "skipped"},
		{"unit unreadable", factory.EgressReport{Checked: true, Warnings: []string{"unknown unit state"}}, "unknown"},
		{"no interface", factory.EgressReport{Checked: true, Notes: []string{"rules pending"}}, "unknown"},
		{"failed and incomplete", factory.EgressReport{Checked: true, Problems: []string{"missing rules"}, Warnings: []string{"unknown unit state"}}, "fail"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			check := cubeEgressDoctorCheck(tc.report)
			if check.Status != tc.status || (tc.status != "ok" && check.Detail == "") {
				t.Fatalf("got %+v, want %s", check, tc.status)
			}
		})
	}
}

func TestMigrateConfigTextPreservesSettingsAndComments(t *testing.T) {
	old := `# operator note: pinned endpoints
factory_version = "0.1.0"

[cube]
# the local Cube API
api_url = "http://127.0.0.1:4000"
template_id = "tpl-test"

[temporal]
host_port = "127.0.0.1:7233"
task_queue = "factory"
`
	updated, changed, err := migrateConfigText(old)
	if err != nil || !changed {
		t.Fatalf("migration: changed=%v error=%v", changed, err)
	}
	if !strings.HasPrefix(updated, "schema_version = 1\n") {
		t.Fatalf("migration did not add schema_version first: %q", updated)
	}
	if strings.Contains(updated, "factory_version") {
		t.Fatalf("migration kept the legacy factory_version: %q", updated)
	}
	// Every comment and value must survive: the migration only adds the schema
	// version and drops the legacy version override.
	for _, want := range []string{
		"# operator note: pinned endpoints",
		"# the local Cube API",
		`api_url = "http://127.0.0.1:4000"`,
		`template_id = "tpl-test"`,
		`host_port = "127.0.0.1:7233"`,
		`task_queue = "factory"`,
	} {
		if !strings.Contains(updated, want) {
			t.Fatalf("migration lost %q: %q", want, updated)
		}
	}

	// A second run is a no-op, so an upgrade script is idempotent.
	again, changedAgain, err := migrateConfigText(updated)
	if err != nil || changedAgain {
		t.Fatalf("second migration: changed=%v error=%v", changedAgain, err)
	}
	if again != updated {
		t.Fatalf("second migration changed the text: %q", again)
	}

	if _, _, err := migrateConfigText("schema_version = 99\n"); err == nil {
		t.Fatal("accepted newer config schema")
	}
	if _, changed, err := migrateConfigText("schema_version = 1\n"); err != nil || changed {
		t.Fatalf("schema-1 config was not treated as current: changed=%v error=%v", changed, err)
	}
}

// TestMigratedExampleConfigValidates proves the documented migration path: a
// pre-schema file (no schema_version, with legacy factory_version) is migrated,
// still parses through the strict decoder, and validates. The checked-in
// example is the release-inventory input, so a regression here would break the
// documented upgrade and the release gate together.
func TestMigratedExampleConfigValidates(t *testing.T) {
	t.Setenv("CUBE_API_URL", "http://127.0.0.1:4000")
	t.Setenv("CUBE_TEMPLATE_ID", "tpl-test")

	legacy := strings.Replace(factory.ExampleConfig(), "\nschema_version = 1\n", "\nfactory_version = \"9.9.9\"\n", 1)
	if strings.Contains("\n"+legacy, "\nschema_version = 1\n") {
		t.Fatal("test fixture still carries schema_version")
	}
	if !strings.Contains(legacy, "factory_version = \"9.9.9\"") {
		t.Fatal("test fixture did not get a legacy factory_version")
	}

	migrated, changed, err := migrateConfigText(legacy)
	if err != nil || !changed {
		t.Fatalf("migration: changed=%v error=%v", changed, err)
	}
	path := filepath.Join(t.TempDir(), "factory.toml")
	if err := os.WriteFile(path, []byte(migrated), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := factory.LoadConfig(path)
	if err != nil {
		t.Fatalf("migrated configuration does not parse: %v", err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("migrated configuration is invalid: %v", err)
	}
	if cfg.FactoryVersion != factory.Version {
		t.Fatalf("factory_version = %q, want the rebuilt default %q", cfg.FactoryVersion, factory.Version)
	}
	if cfg.Cube.TemplateID != "tpl-your-ready-template" {
		t.Fatalf("cube.template_id was not preserved: %q", cfg.Cube.TemplateID)
	}
	if cfg.Lifecycle.Enabled || cfg.Forge.Enabled || cfg.Evidence.Enabled {
		t.Fatalf("migration enabled a disabled-by-default surface: %+v", cfg)
	}
}
