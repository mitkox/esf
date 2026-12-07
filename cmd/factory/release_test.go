package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mitkox/esf/internal/factory"
)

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
