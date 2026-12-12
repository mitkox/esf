package factory

import (
	"strings"
	"testing"
)

func TestHelmChartWorkerQueueExpectations(t *testing.T) {
	for _, tc := range []struct {
		name, enabled, direct, lifecycle string
		settings                         []string
	}{
		{"disabled", "false", "factory", "factory-lifecycle", nil},
		{"enabled", "true", "runs", "changes", []string{"factory.lifecycle.enabled=true", "factory.taskQueue=runs", "factory.lifecycle.taskQueue=changes"}},
	} {
		render := renderHelmChart(t, tc.settings...)
		_, worker, ok := strings.Cut(strings.Join(strings.Fields(render), " "), "containers: - name: factory ")
		if !ok {
			t.Fatalf("%s: factory container missing", tc.name)
		}
		worker, _, _ = strings.Cut(worker, "volumeMounts:")
		for name, value := range map[string]string{
			"ESF_EXPECT_LIFECYCLE_ENABLED":    tc.enabled,
			"ESF_EXPECT_TASK_QUEUE":           tc.direct,
			"ESF_EXPECT_LIFECYCLE_TASK_QUEUE": tc.lifecycle,
		} {
			if !strings.Contains(worker, "- name: "+name+" value: \""+value+"\"") {
				t.Errorf("%s: missing worker environment %s=%q in %s", tc.name, name, value, worker)
			}
		}
	}
}
