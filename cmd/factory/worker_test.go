package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWorkerChecksDeploymentBeforeRuntime(t *testing.T) {
	t.Setenv("CUBE_API_URL", "http://127.0.0.1:4000")
	t.Setenv("CUBE_TEMPLATE_ID", "tpl-test")
	for _, tc := range []struct {
		name, enabled, direct, lifecycle, override, want string
		configEnabled                                    bool
	}{
		{"disabled with stale enabled secret", "false", "direct", "changes", "", "lifecycle.enabled", true},
		{"enabled with stale disabled secret", "true", "direct", "changes", "", "lifecycle.enabled", false},
		{"direct queue changed", "false", "other", "changes", "", "temporal.task_queue", false},
		{"effective direct queue overridden", "true", "direct", "changes", "other", "temporal.task_queue", true},
		{"lifecycle queue changed", "true", "direct", "other", "", "lifecycle.task_queue", true},
		{"matching deployment", "true", "direct", "changes", "", "schema_version", true},
		{"standalone worker", "", "", "", "", "schema_version", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.enabled != "" {
				t.Setenv("ESF_EXPECT_LIFECYCLE_ENABLED", tc.enabled)
				t.Setenv("ESF_EXPECT_TASK_QUEUE", tc.direct)
				t.Setenv("ESF_EXPECT_LIFECYCLE_TASK_QUEUE", tc.lifecycle)
			}
			t.Setenv("TEMPORAL_TASK_QUEUE", tc.override)
			// A later validation error keeps this CLI test away from live services.
			config := fmt.Sprintf(`schema_version = 99
[temporal]
task_queue = "direct"
[lifecycle]
enabled = %t
task_queue = "changes"
`, tc.configEnabled)
			path := filepath.Join(t.TempDir(), "factory.toml")
			if err := os.WriteFile(path, []byte(config), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := executeFactoryCommand(t, "--config", path, "worker")
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("worker error = %v, want %s", err, tc.want)
			}
		})
	}
}
