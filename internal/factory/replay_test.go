package factory

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"go.temporal.io/sdk/client"
	"go.temporal.io/sdk/temporal"
	"go.temporal.io/sdk/worker"
)

// TestReleaseHistoryReplay consumes private Temporal JSON exports offline. It
// registers workflows only, so no activity can contact an external service.
func TestReleaseHistoryReplay(t *testing.T) {
	dir := os.Getenv("ESF_REPLAY_HISTORY_DIR")
	if dir == "" {
		t.Skip("set ESF_REPLAY_HISTORY_DIR to a private directory of Temporal histories")
	}
	var cfg Config
	cfg.Temporal.PayloadKeyring = os.Getenv("ESF_REPLAY_KEYRING")
	paths, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for i, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read history %d: %v", i, err)
		}
		name, err := replayReleaseHistory(cfg, data)
		if err != nil {
			t.Fatalf("replay history %d sha256=%x: %v", i, sha256.Sum256(data), err)
		}
		seen[name] = true
		t.Logf("replayed %s sha256=%x", name, sha256.Sum256(data))
	}
	if !seen[WorkflowName] || !seen[LifecycleWorkflowName] {
		t.Fatal("release replay requires both direct and change lifecycle histories")
	}
}

func replayReleaseHistory(cfg Config, data []byte) (string, error) {
	history, err := client.HistoryFromJSON(bytes.NewReader(data), client.HistoryJSONOptions{})
	if err != nil {
		return "", err
	}
	if len(history.Events) == 0 {
		return "", fmt.Errorf("empty history")
	}
	start := history.Events[0].GetWorkflowExecutionStartedEventAttributes()
	name := start.GetWorkflowType().GetName()
	if name != WorkflowName && name != LifecycleWorkflowName {
		return "", fmt.Errorf("unexpected workflow type %q", name)
	}
	dc, err := TemporalDataConverter(cfg)
	if err != nil {
		return "", err
	}
	opts := worker.WorkflowReplayerOptions{DataConverter: dc}
	if cfg.Temporal.PayloadKeyring != "" {
		opts.FailureConverter = temporal.NewDefaultFailureConverter(temporal.DefaultFailureConverterOptions{
			EncodeCommonAttributes: true, DataConverter: dc,
		})
	}
	replayer, err := worker.NewWorkflowReplayerWithOptions(opts)
	if err != nil {
		return "", err
	}
	replayer.RegisterWorkflowWithOptions(SoftwareChangeWorkflow, workflowRegistrationOptions())
	replayer.RegisterWorkflowWithOptions(ChangeLifecycleWorkflow, lifecycleWorkflowRegistrationOptions())
	return name, replayer.ReplayWorkflowHistory(nil, history)
}

func TestReleaseReplayRejectsIncompleteHistory(t *testing.T) {
	for _, raw := range []string{"{}", `{"events":[{}]}`, `{"events":[{"workflowExecutionStartedEventAttributes":{"workflowType":{"name":"other"}}}]}`} {
		if _, err := replayReleaseHistory(Config{}, []byte(raw)); err == nil {
			t.Fatal("accepted incomplete or foreign Temporal history")
		}
	}
}
