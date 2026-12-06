package factory

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mitkox/esf/internal/factoryartifacts"
	"github.com/mitkox/esf/internal/identity"
)

func TestAppendAuditRedactsEveryFreeFormField(t *testing.T) {
	factory, err := artifacts.NewLocal(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocal: %v", err)
	}
	store, err := factory.ForRun("run-audit-redaction")
	if err != nil {
		t.Fatalf("ForRun: %v", err)
	}
	secret := "sk-1234567890abcdefghijklmnop" // gitleaks:allow -- synthetic redaction fixture, never a credential
	entry := AuditEntry{
		Action:         AuditReviewDecision,
		Actor:          "operator-" + secret,
		ActorID:        "actor-" + secret,
		ActorSource:    "forge",
		Verified:       true,
		Channel:        "channel-" + secret,
		ArtifactDigest: "artifact-" + secret,
		PolicyDigest:   "policy-" + secret,
		ActionID:       "action-" + secret,
		Error:          "request failed with " + secret,
		Detail:         map[string]any{"note": "please inspect " + secret, "nested": map[string]any{"token": secret}},
		Outcome:        AuditOutcomeAttempted,
	}
	if err := AppendAudit(store, entry, NewRedactor(secret)); err != nil {
		t.Fatalf("AppendAudit: %v", err)
	}
	data, err := store.Read(ArtifactAudit)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if strings.Contains(string(data), secret) {
		t.Fatalf("audit contains credential value: %s", data)
	}
	if !strings.Contains(string(data), RedactionMask) {
		t.Fatalf("audit does not show redaction marker: %s", data)
	}
}

// TestAuditLegacyLinesRoundTrip pins the additive contract: audit lines written
// before identity attribution existed must read back with their legacy fields
// intact and must not be rewritten into a shape old readers cannot decode.
func TestAuditLegacyLinesRoundTrip(t *testing.T) {
	factory, err := artifacts.NewLocal(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocal: %v", err)
	}
	store, err := factory.ForRun("run-legacy-audit")
	if err != nil {
		t.Fatalf("ForRun: %v", err)
	}
	legacy := `{"at":"2026-01-02T03:04:05Z","action":"attach","run_id":"run-legacy-audit","actor":"old-operator","outcome":"ATTEMPTED","detail":{"port":3000}}` + "\n"
	path := filepath.Join(store.Dir(), AuditPath)
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}

	entries, err := ReadAudit(store)
	if err != nil {
		t.Fatalf("ReadAudit: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("entries = %d, want 1", len(entries))
	}
	got := entries[0]
	if got.Action != AuditAttach || got.Actor != "old-operator" || got.RunID != "run-legacy-audit" || got.Outcome != AuditOutcomeAttempted {
		t.Fatalf("legacy entry decoded incorrectly: %+v", got)
	}
	if got.ActorID != "" || got.ActorSource != "" || got.Verified || got.Channel != "" || got.ArtifactDigest != "" || got.PolicyDigest != "" || got.ActionID != "" {
		t.Fatalf("legacy entry gained new attribution: %+v", got)
	}

	// Appending an attributed entry must leave the legacy line byte-identical.
	if err := AppendAudit(store, AuditEntry{
		Action:         AuditMerge,
		ActorID:        "alice@example.org",
		ActorSource:    identity.SourceForge,
		Verified:       true,
		Channel:        "forge",
		ArtifactDigest: "sha256:" + strings.Repeat("a", 64),
		PolicyDigest:   "sha256:" + strings.Repeat("b", 64),
		ActionID:       "op-1",
		Outcome:        "SUCCEEDED",
	}); err != nil {
		t.Fatalf("AppendAudit: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	if len(lines) != 2 || lines[0] != strings.TrimSuffix(legacy, "\n") {
		t.Fatalf("legacy audit line was rewritten:\n%s", data)
	}
	entries, err = ReadAudit(store)
	if err != nil || len(entries) != 2 {
		t.Fatalf("ReadAudit after append: %d entries, %v", len(entries), err)
	}
	if entries[1].ActorID != "alice@example.org" || entries[1].ActorSource != identity.SourceForge || !entries[1].Verified {
		t.Fatalf("attributed entry decoded incorrectly: %+v", entries[1])
	}
}

// TestAuditEntryOmitsUnsetAttributionFields keeps the legacy JSON shape when a
// caller records only the pre-identity fields.
func TestAuditEntryOmitsUnsetAttributionFields(t *testing.T) {
	t.Parallel()
	data, err := json.Marshal(AuditEntry{Action: AuditAttach, RunID: "run-1", Actor: "old-operator", Outcome: AuditOutcomeAttempted})
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	for _, key := range []string{"actor_id", "actor_source", "verified", "channel", "artifact_digest", "policy_digest", "action_id"} {
		if strings.Contains(string(data), `"`+key+`"`) {
			t.Fatalf("unset attribution field %q was serialised: %s", key, data)
		}
	}
}

func TestAuditChangeScopedTrailIsRedacted(t *testing.T) {
	root := t.TempDir()
	secret := "sk-1234567890abcdefghijklmnop" // gitleaks:allow -- synthetic redaction fixture
	entry := AuditEntry{
		Action:         AuditMerge,
		ActorID:        "service:operator",
		ActorSource:    identity.SourceService,
		Verified:       true,
		Channel:        "cli",
		ArtifactDigest: "sha256:" + strings.Repeat("c", 64),
		PolicyDigest:   "sha256:" + strings.Repeat("d", 64),
		ActionID:       "change-1-merge",
		Outcome:        "SUCCEEDED",
		Detail:         map[string]any{"note": "operator supplied " + secret},
	}
	if err := AppendChangeAudit(root, "change-1", entry, NewRedactor(secret)); err != nil {
		t.Fatalf("AppendChangeAudit: %v", err)
	}
	if err := AppendChangeAudit(root, "change-1", AuditEntry{Action: AuditReopen, Outcome: AuditOutcomeAttempted}); err != nil {
		t.Fatalf("AppendChangeAudit (second): %v", err)
	}

	path := filepath.Join(root, ChangeDirName, "change-1.audit.jsonl")
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("change audit file: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("change audit mode = %04o, want 0600", info.Mode().Perm())
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), secret) {
		t.Fatalf("change audit contains a credential value: %s", data)
	}
	entries, err := ReadChangeAudit(root, "change-1")
	if err != nil {
		t.Fatalf("ReadChangeAudit: %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("entries = %d, want 2", len(entries))
	}
	first := entries[0]
	if first.Action != AuditMerge || first.ActorID != "service:operator" || first.ActorSource != identity.SourceService || !first.Verified ||
		first.Channel != "cli" || first.ActionID != "change-1-merge" || first.ArtifactDigest == "" || first.PolicyDigest == "" {
		t.Fatalf("change-scoped entry decoded incorrectly: %+v", first)
	}
	if entries[1].Action != AuditReopen {
		t.Fatalf("second entry = %+v", entries[1])
	}
}

func TestAuditChangeScopedTrailRejectsUnsafeIdentifiers(t *testing.T) {
	t.Parallel()
	entry := AuditEntry{Action: AuditReopen, Outcome: AuditOutcomeAttempted}
	for _, changeID := range []string{"", ".", "..", "../escape", "a/b", `a\b`} {
		if err := AppendChangeAudit(t.TempDir(), changeID, entry); err == nil {
			t.Fatalf("unsafe change id %q accepted for append", changeID)
		}
		if _, err := ReadChangeAudit(t.TempDir(), changeID); err == nil {
			t.Fatalf("unsafe change id %q accepted for read", changeID)
		}
	}
	if err := AppendChangeAudit("", "change-1", entry); err == nil {
		t.Fatal("empty artifact root accepted")
	}
}
