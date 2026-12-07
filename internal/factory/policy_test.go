package factory

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mitkox/esf/internal/tomlx"
)

func riskTestPolicy() RiskPolicy {
	return RiskPolicy{
		Ceiling:            "low",
		Approvals:          map[string]int{"low": 0, "human-approval": 1, "high": 2},
		AutoMerge:          []string{"low"},
		DocsAllowlist:      []string{"docs/", "*.md", "README.md"},
		TestAllowlist:      []string{"*_test.go", "tests/", "testdata/"},
		RequiredPermission: DefaultRiskPolicyPermission,
		ApprovalLifetime:   tomlx.FromStd(24 * time.Hour),
		Scopes:             map[string]ScopeRisk{"default": {Ceiling: "low"}},
		WorkTypes: map[string]WorkTypeRisk{
			"docs":        {Tier: "low"},
			"maintenance": {Tier: "low"},
			"feature":     {Tier: "human-approval", RequiresSpec: true},
			"release":     {Tier: "high", RequiresSpec: true},
		},
	}
}

func riskTestConfig() Config {
	return Config{
		Storage:  StorageConfig{DataDir: ".factory"},
		Scopes:   map[string]ScopeConfig{DefaultScope: {}},
		Policies: map[string]RiskPolicy{"standard": riskTestPolicy()},
	}
}

func riskTestSnapshot(t *testing.T) RiskPolicySnapshot {
	t.Helper()
	snapshot := riskTestConfig().RiskPolicySnapshot("standard")
	if snapshot.FailClosedReason != "" {
		t.Fatalf("test policy is not usable: %s", snapshot.FailClosedReason)
	}
	return snapshot
}

func TestParsePatchPaths(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		patch   string
		want    []string
		wantErr bool
	}{
		{
			name: "modified file",
			patch: `diff --git a/docs/guide.md b/docs/guide.md
index 111..222 100644
--- a/docs/guide.md
+++ b/docs/guide.md
@@ -1 +1 @@
-old
+new
`,
			want: []string{"docs/guide.md"},
		},
		{
			name: "new and deleted files",
			patch: `diff --git a/new.go b/new.go
new file mode 100644
--- /dev/null
+++ b/new.go
@@ -0,0 +1 @@
+package new
diff --git a/old.go b/old.go
deleted file mode 100644
--- a/old.go
+++ /dev/null
@@ -1 +0,0 @@
-package old
`,
			want: []string{"new.go", "old.go"},
		},
		{
			name: "rename keeps both sides",
			patch: `diff --git a/deploy/prod.yaml b/config/prod.yaml
similarity index 90%
rename from deploy/prod.yaml
rename to config/prod.yaml
`,
			want: []string{"config/prod.yaml", "deploy/prod.yaml"},
		},
		{
			name: "binary file",
			patch: `diff --git a/assets/logo.png b/assets/logo.png
new file mode 100644
index 0000000..abcdef0
Binary files /dev/null and b/assets/logo.png differ
`,
			want: []string{"assets/logo.png"},
		},
		{
			name: "quoted path with a space",
			patch: `diff --git "a/docs/release notes.md" "b/docs/release notes.md"
--- "a/docs/release notes.md"
+++ "b/docs/release notes.md"
`,
			want: []string{"docs/release notes.md"},
		},
		{
			name:    "empty patch fails closed",
			patch:   "  \n",
			wantErr: true,
		},
		{
			name:    "hunk before a file header is malformed",
			patch:   "@@ -1 +1 @@\n-old\n+new\n",
			wantErr: true,
		},
		{
			name:    "diff header with one path is malformed",
			patch:   "diff --git a/only-one\n",
			wantErr: true,
		},
		{
			name:    "content without any file path is malformed",
			patch:   "just some text\n",
			wantErr: true,
		},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			paths, err := ParsePatchPaths([]byte(tc.patch))
			if tc.wantErr {
				if err == nil {
					t.Fatalf("malformed patch was accepted: %v", paths)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParsePatchPaths: %v", err)
			}
			if strings.Join(paths, ",") != strings.Join(tc.want, ",") {
				t.Fatalf("paths = %v, want %v", paths, tc.want)
			}
		})
	}
}

func TestRiskTierVocabulary(t *testing.T) {
	t.Parallel()

	if RiskTierLow.Valid() == false || !RiskTierHumanApproval.Valid() || !RiskTierHigh.Valid() {
		t.Fatal("known tiers must be valid")
	}
	if RiskTier("Critical").Valid() {
		t.Fatal("an unknown tier must not be valid")
	}
	if RiskTier("LOW").Valid() {
		t.Fatal("tiers must not be case folded")
	}
	if higherRiskTier(RiskTierLow, RiskTierHigh) != RiskTierHigh {
		t.Fatal("risk order is wrong")
	}
	if RiskTier("unknown").Rank() <= RiskTierHigh.Rank() {
		t.Fatal("an unknown tier must rank above every known tier")
	}
}

func TestEvaluateRiskScenarios(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name          string
		facts         RiskFacts
		wantTier      RiskTier
		wantAuto      bool
		wantFail      bool
		wantApprovals int
		wantSpec      bool
		reason        string
	}{
		{
			name:          "docs-only change is low risk and may act unattended",
			facts:         RiskFacts{WorkType: "docs", ChangedPaths: []string{"docs/guide.md"}, VerificationSucceeded: true},
			wantTier:      RiskTierLow,
			wantAuto:      true,
			wantApprovals: 0,
		},
		{
			name:          "test-only change is inside the test allowlist",
			facts:         RiskFacts{WorkType: "maintenance", ChangedPaths: []string{"internal/factory/policy_test.go"}, VerificationSucceeded: true},
			wantTier:      RiskTierLow,
			wantAuto:      true,
			wantApprovals: 0,
		},
		{
			name:          "deploy configuration is high risk and always human",
			facts:         RiskFacts{WorkType: "maintenance", ChangedPaths: []string{"deploy/production.yaml"}, VerificationSucceeded: true},
			wantTier:      RiskTierHigh,
			wantApprovals: 2,
			wantSpec:      true,
		},
		{
			name:          "CI workflow is high risk and always human",
			facts:         RiskFacts{WorkType: "maintenance", ChangedPaths: []string{".github/workflows/ci.yml"}, VerificationSucceeded: true},
			wantTier:      RiskTierHigh,
			wantApprovals: 2,
			wantSpec:      true,
		},
		{
			name:          "authentication path is high risk",
			facts:         RiskFacts{WorkType: "maintenance", ChangedPaths: []string{"internal/identity/token.go"}, VerificationSucceeded: true},
			wantTier:      RiskTierHigh,
			wantApprovals: 2,
			wantSpec:      true,
		},
		{
			name:          "migration is high risk",
			facts:         RiskFacts{WorkType: "maintenance", ChangedPaths: []string{"migrations/0001.sql"}, VerificationSucceeded: true},
			wantTier:      RiskTierHigh,
			wantApprovals: 2,
			wantSpec:      true,
		},
		{
			name:          "source outside the allowlist is at least human-approval",
			facts:         RiskFacts{WorkType: "maintenance", ChangedPaths: []string{"internal/factory/workflow.go"}, VerificationSucceeded: true},
			wantTier:      RiskTierHumanApproval,
			wantApprovals: 1,
			reason:        "outside the docs or test allowlist",
		},
		{
			name: "forge labels and the title cannot lower the computed tier",
			facts: RiskFacts{
				WorkType:              "maintenance",
				ChangedPaths:          []string{"internal/factory/workflow.go"},
				VerificationSucceeded: true,
				Labels:                []string{"risk:low", "docs-only"},
				Title:                 "docs: clarify the operator guide",
			},
			wantTier:      RiskTierHumanApproval,
			wantApprovals: 1,
		},
		{
			name:          "failed verification fails closed",
			facts:         RiskFacts{WorkType: "docs", ChangedPaths: []string{"docs/guide.md"}, VerificationSucceeded: false},
			wantTier:      RiskTierHumanApproval,
			wantFail:      true,
			wantApprovals: 1,
			reason:        "verification",
		},
		{
			name:          "an empty captured patch fails closed",
			facts:         RiskFacts{WorkType: "docs", VerificationSucceeded: true},
			wantTier:      RiskTierHumanApproval,
			wantFail:      true,
			wantApprovals: 1,
			reason:        "no changed paths",
		},
		{
			name:          "feature work requires a spec",
			facts:         RiskFacts{WorkType: "feature", ChangedPaths: []string{"docs/feature.md"}, VerificationSucceeded: true},
			wantTier:      RiskTierHumanApproval,
			wantApprovals: 1,
			wantSpec:      true,
		},
		{
			name:          "a sensitive environment always needs a human",
			facts:         RiskFacts{WorkType: "docs", Environment: "production", ChangedPaths: []string{"docs/guide.md"}, VerificationSucceeded: true},
			wantTier:      RiskTierHumanApproval,
			wantApprovals: 1,
		},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			decision := EvaluateRisk(riskTestSnapshot(t), tc.facts)
			if decision.Tier != tc.wantTier {
				t.Fatalf("tier = %q, want %q (decision %+v)", decision.Tier, tc.wantTier, decision)
			}
			if decision.AutoApprove != tc.wantAuto {
				t.Fatalf("auto approve = %v, want %v (%+v)", decision.AutoApprove, tc.wantAuto, decision)
			}
			if decision.FailClosed != tc.wantFail {
				t.Fatalf("fail closed = %v, want %v (%+v)", decision.FailClosed, tc.wantFail, decision)
			}
			if decision.RequiredApprovals != tc.wantApprovals {
				t.Fatalf("required approvals = %d, want %d (%+v)", decision.RequiredApprovals, tc.wantApprovals, decision)
			}
			if decision.RequiresSpec != tc.wantSpec {
				t.Fatalf("requires spec = %v, want %v (%+v)", decision.RequiresSpec, tc.wantSpec, decision)
			}
			if tc.reason != "" && !strings.Contains(strings.ToLower(decision.Reason), strings.ToLower(tc.reason)) {
				t.Fatalf("reason %q does not mention %q", decision.Reason, tc.reason)
			}
		})
	}
}

func TestEvaluateRiskRaisesAProvisionalLowTierFromThePatch(t *testing.T) {
	t.Parallel()

	snapshot := riskTestSnapshot(t)
	provisional := snapshot.Provisional("docs", DefaultScope, "staging")
	if provisional.Tier != RiskTierLow || !provisional.AutoApprove {
		t.Fatalf("provisional decision = %+v", provisional)
	}
	enforced := EvaluateRisk(snapshot, RiskFacts{
		WorkType:              "docs",
		Scope:                 DefaultScope,
		Environment:           "staging",
		ChangedPaths:          []string{"deploy/values.yaml"},
		VerificationSucceeded: true,
	})
	if enforced.Tier != RiskTierHigh {
		t.Fatalf("enforced tier = %q, want high", enforced.Tier)
	}
	if enforced.AutoApprove || enforced.RequiredApprovals == 0 {
		t.Fatalf("a sensitive patch was allowed to auto-approve: %+v", enforced)
	}
}

func TestEvaluateRiskFailsClosedWithoutAPolicyOrAKnownWorkType(t *testing.T) {
	t.Parallel()

	missing := riskTestConfig()
	missing.Policies = nil
	decision := EvaluateRisk(missing.RiskPolicySnapshot("standard"), RiskFacts{
		WorkType:              "docs",
		ChangedPaths:          []string{"docs/guide.md"},
		VerificationSucceeded: true,
	})
	if !decision.FailClosed || decision.Tier != RiskTierHumanApproval || decision.AutoApprove {
		t.Fatalf("missing policy decision = %+v", decision)
	}
	if !strings.Contains(decision.Reason, "not configured") {
		t.Fatalf("missing policy reason = %q", decision.Reason)
	}

	snapshot := riskTestSnapshot(t)
	unknown := EvaluateRisk(snapshot, RiskFacts{
		WorkType:              "chore",
		ChangedPaths:          []string{"docs/guide.md"},
		VerificationSucceeded: true,
	})
	if !unknown.FailClosed || unknown.AutoApprove || unknown.RequiredApprovals == 0 {
		t.Fatalf("unknown work type decision = %+v", unknown)
	}
	if !strings.Contains(unknown.Reason, "work type") {
		t.Fatalf("unknown work type reason = %q", unknown.Reason)
	}
}

func TestPolicyCeilingAndScopeNarrowing(t *testing.T) {
	t.Parallel()

	cfg := riskTestConfig()
	policy := riskTestPolicy()
	// This policy deliberately permits the human-approval tier to act
	// unattended, which lets the scope override be observed.
	policy.Ceiling = "human-approval"
	policy.Approvals = map[string]int{"low": 0, "human-approval": 0, "high": 2}
	policy.AutoMerge = []string{"low", "human-approval"}
	policy.Scopes = map[string]ScopeRisk{
		DefaultScope: {Ceiling: "human-approval"},
		"restricted": {Ceiling: "low"},
	}
	cfg.Policies["permissive"] = policy
	cfg.Scopes["restricted"] = ScopeConfig{}
	snapshot := cfg.RiskPolicySnapshot("permissive")
	if snapshot.FailClosedReason != "" {
		t.Fatalf("policy: %s", snapshot.FailClosedReason)
	}
	facts := RiskFacts{WorkType: "feature", Scope: DefaultScope, ChangedPaths: []string{"docs/feature.md"}, VerificationSucceeded: true}
	if decision := EvaluateRisk(snapshot, facts); !decision.AutoApprove {
		t.Fatalf("policy ceiling did not permit the unattended tier: %+v", decision)
	}
	facts.Scope = "restricted"
	decision := EvaluateRisk(snapshot, facts)
	if decision.AutoApprove || decision.RequiredApprovals == 0 {
		t.Fatalf("a scope with a narrower ceiling still auto-approved: %+v", decision)
	}
}

func TestRiskPolicyValidation(t *testing.T) {
	t.Parallel()

	valid := riskTestPolicy()
	cases := []struct {
		name    string
		mutate  func(*RiskPolicy)
		wantErr string
	}{
		{"valid", func(*RiskPolicy) {}, ""},
		{"unknown ceiling", func(p *RiskPolicy) { p.Ceiling = "critical" }, "unknown risk tier"},
		{"auto-merge above the ceiling", func(p *RiskPolicy) { p.Ceiling = "low"; p.AutoMerge = []string{"high"} }, "above the policy ceiling"},
		{"negative approval count", func(p *RiskPolicy) { p.Approvals["high"] = -1 }, "approval count"},
		{"unknown permission", func(p *RiskPolicy) { p.RequiredPermission = "owner" }, "unknown repository permission"},
		{"lifetime too small", func(p *RiskPolicy) { p.ApprovalLifetime = tomlx.FromStd(time.Second) }, "approval_lifetime"},
		{"absolute allowlist pattern", func(p *RiskPolicy) { p.DocsAllowlist = []string{"/etc/passwd"} }, "repository-relative"},
		{"traversing allowlist pattern", func(p *RiskPolicy) { p.DocsAllowlist = []string{"../secrets"} }, "must not traverse"},
		{"no work types", func(p *RiskPolicy) { p.WorkTypes = nil }, "work_types"},
		{"undeclared work type tier", func(p *RiskPolicy) { p.WorkTypes["docs"] = WorkTypeRisk{} }, "unknown risk tier"},
		{"scope above the ceiling", func(p *RiskPolicy) { p.Scopes = map[string]ScopeRisk{"default": {Ceiling: "high"}} }, "may only narrow"},
		{"scope without a ceiling", func(p *RiskPolicy) { p.Scopes = map[string]ScopeRisk{"default": {}} }, "ceiling is required"},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			policy := valid
			policy.Approvals = map[string]int{"low": 0, "human-approval": 1, "high": 2}
			policy.WorkTypes = map[string]WorkTypeRisk{
				"docs": {Tier: "low"}, "feature": {Tier: "human-approval", RequiresSpec: true},
			}
			policy.Scopes = map[string]ScopeRisk{DefaultScope: {Ceiling: "low"}}
			tc.mutate(&policy)
			err := policy.Validate("standard")
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("valid policy rejected: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("%s accepted", tc.name)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error %q does not mention %q", err, tc.wantErr)
			}
		})
	}
}

func TestRiskPolicyDigestTracksTheEffectivePolicy(t *testing.T) {
	t.Parallel()

	cfg := riskTestConfig()
	first := cfg.RiskPolicySnapshot("standard")
	if first.Digest == "" {
		t.Fatal("policy digest is empty")
	}
	again := cfg.RiskPolicySnapshot("standard")
	if again.Digest != first.Digest {
		t.Fatalf("policy digest is not deterministic: %q != %q", again.Digest, first.Digest)
	}
	// A change that does not alter the effective rules keeps the digest.
	policy := cfg.Policies["standard"]
	policy.DocsAllowlist = append(policy.DocsAllowlist, "docs/")
	cfg.Policies["standard"] = policy
	if snapshot := cfg.RiskPolicySnapshot("standard"); snapshot.Digest != first.Digest {
		t.Fatal("a duplicate allowlist entry changed the policy digest")
	}
	policy.DocsAllowlist = append(policy.DocsAllowlist, "handbook/")
	cfg.Policies["standard"] = policy
	changed := cfg.RiskPolicySnapshot("standard")
	if changed.Digest == first.Digest {
		t.Fatal("a policy change did not change the digest")
	}
	if !strings.Contains(changed.Digest, "sha256:") {
		t.Fatalf("digest = %q", changed.Digest)
	}
}

func TestRiskPolicyHelperReportsEveryConfiguredPolicy(t *testing.T) {
	t.Parallel()

	cfg := riskTestConfig()
	cfg.Policies["broken"] = RiskPolicy{Ceiling: "critical"}
	if problems := cfg.validateRiskPolicies(); len(problems) == 0 {
		t.Fatal("an invalid policy was not reported")
	}
	if problems := riskTestConfig().validateRiskPolicies(); len(problems) != 0 {
		t.Fatalf("a valid policy was reported as a problem: %v", problems)
	}
}

func riskTriageIntake() LifecycleIntakeRequest {
	return LifecycleIntakeRequest{
		ChangeID:            "chg-risk-1",
		Source:              ChangeSource{Kind: "github", ID: "WI-1", Requester: "alice"},
		WorkType:            "feature",
		InputDigest:         "sha256:input",
		Repository:          "https://github.com/acme/service",
		Revision:            strings.Repeat("a", 40),
		Harness:             "opencode2",
		VerificationProfile: "default",
		Scope:               DefaultScope,
		DeployTarget:        "staging",
		Environment:         "staging",
		RiskPolicy:          "standard",
		Task:                "implement the feature",
	}
}

func TestPrepareRiskTriageWritesAVersionedDeterministicSpec(t *testing.T) {
	t.Parallel()

	cfg := riskTestConfig()
	cfg.Storage.DataDir = t.TempDir()
	cfg.Verification = defaultVerificationProfiles()
	now := time.Now().UTC()
	intake := riskTriageIntake()

	record, err := PrepareRiskTriage(cfg, intake, now)
	if err != nil {
		t.Fatalf("PrepareRiskTriage: %v", err)
	}
	if record.Provisional.Tier != RiskTierHumanApproval || !record.Provisional.RequiresSpec {
		t.Fatalf("provisional triage = %+v", record.Provisional)
	}
	if record.SpecVersion != 1 || record.SpecDigest == "" {
		t.Fatalf("spec = version %d digest %q", record.SpecVersion, record.SpecDigest)
	}
	specDir := filepath.Join(cfg.Storage.DataDir, ChangeDirName, riskSpecsDirName, intake.ChangeID)
	entries, err := os.ReadDir(specDir)
	if err != nil {
		t.Fatalf("read spec dir: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("spec versions = %d, want 1", len(entries))
	}
	loaded, err := ReadRiskTriage(cfg.Storage.DataDir, intake.ChangeID)
	if err != nil {
		t.Fatalf("ReadRiskTriage: %v", err)
	}
	if loaded.SpecDigest != record.SpecDigest || loaded.PolicyDigest != record.PolicyDigest {
		t.Fatalf("triage record did not round-trip: %+v", loaded)
	}

	// A duplicate intake reuses the recorded spec rather than minting a version.
	again, err := PrepareRiskTriage(cfg, intake, now.Add(time.Minute))
	if err != nil {
		t.Fatalf("PrepareRiskTriage duplicate: %v", err)
	}
	if again.SpecVersion != 1 || again.SpecDigest != record.SpecDigest {
		t.Fatalf("duplicate intake minted a new spec: version %d digest %q", again.SpecVersion, again.SpecDigest)
	}

	// A policy change produces a new spec version bound to the new digest.
	policy := cfg.Policies["standard"]
	policy.DocsAllowlist = append(policy.DocsAllowlist, "handbook/")
	cfg.Policies["standard"] = policy
	third, err := PrepareRiskTriage(cfg, intake, now.Add(2*time.Minute))
	if err != nil {
		t.Fatalf("PrepareRiskTriage changed policy: %v", err)
	}
	if third.SpecVersion != 2 || third.SpecDigest == record.SpecDigest {
		t.Fatalf("policy change did not version the spec: version %d digest %q", third.SpecVersion, third.SpecDigest)
	}
	if third.PolicyDigest == record.PolicyDigest {
		t.Fatal("policy digest did not change")
	}
}

func TestPrepareRiskTriageRecordsAFailClosedDecisionForAMissingPolicy(t *testing.T) {
	t.Parallel()

	cfg := riskTestConfig()
	cfg.Storage.DataDir = t.TempDir()
	intake := riskTriageIntake()
	intake.RiskPolicy = "missing"
	record, err := PrepareRiskTriage(cfg, intake, time.Now().UTC())
	if err != nil {
		t.Fatalf("PrepareRiskTriage: %v", err)
	}
	if !record.Provisional.FailClosed || record.Provisional.AutoApprove {
		t.Fatalf("missing policy did not fail closed: %+v", record.Provisional)
	}
	if !strings.Contains(record.PolicyFailClosed, "not configured") {
		t.Fatalf("fail-closed reason = %q", record.PolicyFailClosed)
	}
}

func TestRecordTriageSetsThePreActivationFields(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	changes, err := NewChangeStore(root)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	lifecycle := NewChangeLifecycle(now)
	for _, state := range []ChangeState{LifecycleTriaged, LifecycleReady} {
		if err := lifecycle.Advance(state, LifecycleSystemActor, "test", now); err != nil {
			t.Fatal(err)
		}
	}
	change, _, err := changes.OpenChange(Change{
		ChangeID:  "chg-triage",
		Status:    ChangeOpen,
		Lifecycle: &lifecycle,
	})
	if err != nil {
		t.Fatal(err)
	}
	updated, err := changes.RecordTriage(change.ChangeID, "feature", RiskTierHumanApproval, now)
	if err != nil {
		t.Fatalf("RecordTriage: %v", err)
	}
	if updated.Lifecycle.WorkType != "feature" || updated.Lifecycle.RiskTier != string(RiskTierHumanApproval) {
		t.Fatalf("triage fields = %+v", updated.Lifecycle)
	}
	// An active change is never moved back to its triage tier.
	activeChange := AppendActivation(updated, "run-triage", "", ActivationInitial, "test", DefaultScope, now)
	if err := changes.Save(activeChange); err != nil {
		t.Fatalf("save activation: %v", err)
	}
	active, err := changes.AdvanceLifecycle(change.ChangeID, LifecycleImplementing, LifecycleSystemActor, "test", now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := changes.RecordTriage(active.ChangeID, "docs", RiskTierLow, now); err != nil {
		t.Fatalf("RecordTriage on an active change: %v", err)
	}
	reloaded, err := changes.Load(change.ChangeID)
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.Lifecycle.RiskTier != string(RiskTierHumanApproval) {
		t.Fatalf("active change tier was lowered to %q", reloaded.Lifecycle.RiskTier)
	}
}

func TestRiskTriageStoreRefusesAnEscapingChangeID(t *testing.T) {
	t.Parallel()

	store, err := NewRiskTriageStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Load("../escape"); err == nil {
		t.Fatal("a traversing change id was accepted")
	}
	if err := store.Save(RiskTriageRecord{ChangeID: "chg-ok"}); err != nil {
		t.Fatalf("Save: %v", err)
	}
	info, err := os.Stat(filepath.Join(store.root, "chg-ok.json"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("triage record mode = %o, want 600", info.Mode().Perm())
	}
	if _, err := store.Load("chg-missing"); !errors.Is(err, ErrRiskTriageNotFound) {
		t.Fatalf("missing record error = %v", err)
	}
}
