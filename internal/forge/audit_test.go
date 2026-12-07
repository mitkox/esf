package forge

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestFileAuditorBoundsGrowthAndKeepsRecentEvidence is the disk-bound guard: an
// unauthenticated rejection flood appends one entry per refused request, so the
// persistent trail must rotate instead of growing without bound.
func TestFileAuditorBoundsGrowthAndKeepsRecentEvidence(t *testing.T) {
	root := t.TempDir()
	const limit int64 = 1024
	auditor, err := NewFileAuditorLimit(root, limit)
	if err != nil {
		t.Fatalf("NewFileAuditorLimit: %v", err)
	}
	at := time.Unix(1_800_000_000, 0).UTC()
	for i := 0; i < 40; i++ {
		entry := Entry{
			At: at, Action: ActionWebhook, Source: "github", Channel: "webhook",
			Outcome: OutcomeFailed,
			Error:   "rejected delivery " + strings.Repeat("x", 32),
		}
		if err := auditor.Record(entry); err != nil {
			t.Fatalf("Record %d: %v", i, err)
		}
	}

	path := filepath.Join(root, ForgeDirName, "audit.jsonl")
	current, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat current generation: %v", err)
	}
	if current.Size() > limit {
		t.Fatalf("current generation grew to %d bytes past the %d-byte cap", current.Size(), limit)
	}
	rotated, err := os.Stat(path + ".1")
	if err != nil {
		t.Fatalf("rotated generation missing: %v", err)
	}
	if rotated.Size() > limit {
		t.Fatalf("rotated generation grew to %d bytes past the %d-byte cap", rotated.Size(), limit)
	}
	if total := current.Size() + rotated.Size(); total > 2*limit {
		t.Fatalf("persistent trail = %d bytes, want at most %d", total, 2*limit)
	}

	// The most recent evidence must survive rotation.
	entries, err := ReadAudit(root)
	if err != nil {
		t.Fatalf("ReadAudit: %v", err)
	}
	if len(entries) == 0 {
		t.Fatal("ReadAudit returned no recent evidence after rotation")
	}
	last := entries[len(entries)-1]
	if last.Action != ActionWebhook || !strings.HasPrefix(last.Error, "rejected delivery") {
		t.Fatalf("last audit entry = %+v, want the most recent rejection", last)
	}
}

func TestNewFileAuditorLimitRejectsNonPositiveCap(t *testing.T) {
	if _, err := NewFileAuditorLimit(t.TempDir(), 0); err == nil {
		t.Fatal("zero audit size cap was accepted")
	}
	if _, err := NewFileAuditorLimit(t.TempDir(), -1); err == nil {
		t.Fatal("negative audit size cap was accepted")
	}
}
