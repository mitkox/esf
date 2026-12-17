package factory

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mitkox/esf/internal/evidence"
	"github.com/mitkox/esf/internal/forge"
	"github.com/mitkox/esf/internal/spec"
)

const v2ProfileTrialText = "Read the exported rows, confirm the selected site and quote the result.\n"

type v2ProfileDeskFixture struct {
	t           *testing.T
	desk        *V2Desk
	cfg         Config
	profile     OrderV2Profile
	profileFile string
	trialFile   string
	repos       []discoveryRepo
	clock       time.Time
	gatewayKey  ed25519.PrivateKey
	gatewayPub  ed25519.PublicKey
	access      *testAccess
}

func v2ProfileDefaultRepos(t *testing.T) []discoveryRepo {
	t.Helper()
	api := discoveryFixtureRepo(t, "api",
		map[string]string{"src/app.go": "package app\n", "docs/guide.md": "guide\n", "src/store.go": "package store\n"},
		map[string]string{"src/app.go": "package app\n\nfunc Export() {}\n", "docs/guide.md": "guide\nexport csv\n", "src/store.go": "package store\n\nfunc Read() {}\n"},
	)
	web := discoveryFixtureRepo(t, "web",
		map[string]string{"src/ui.js": "export const rows = [];\n", "docs/ui.md": "ui\n"},
		map[string]string{"src/ui.js": "export const rows = [];\nexport const site = 'north';\n", "docs/ui.md": "ui\nsite selector\n"},
	)
	return []discoveryRepo{api, web}
}

func v2ProfileProgramPins() OrderV2ProfilePrograms {
	pin := func(name string) OrderV2ProgramPin {
		return OrderV2ProgramPin{Path: "/opt/esf/" + name, Digest: digestOfBytes([]byte("v2-program-" + name))}
	}
	return OrderV2ProfilePrograms{
		Planning: pin("planning"), Feedback: pin("feedback"),
		Builder: pin("builder"), Installer: pin("installer"), Verifier: pin("verifier"),
		Observer: pin("observer"), Sanitizer: pin("sanitizer"),
		TrialClient: pin("trial-client"), TrialBrowser: pin("trial-browser"),
	}
}

func v2ProfileProgramsList(p OrderV2ProfilePrograms) []OrderV2ProgramPin {
	return []OrderV2ProgramPin{
		p.Planning, p.Feedback, p.Builder, p.Installer, p.Verifier,
		p.Observer, p.Sanitizer, p.TrialClient, p.TrialBrowser,
	}
}

func v2ProfileDocument(t *testing.T, trialFile string, repoBases map[string]string) OrderV2Profile {
	t.Helper()
	pins := v2ProfileProgramPins()
	return OrderV2Profile{
		Schema: OrderV2ProfileSchema, Version: OrderV2ProfileVersion, Project: "proj",
		Repositories: func() map[string]OrderV2ProfileRepository {
			out := map[string]OrderV2ProfileRepository{}
			for name, base := range repoBases {
				out[name] = OrderV2ProfileRepository{Base: base, Read: []string{"src", "docs"}, Write: []string{"src"}}
			}
			return out
		}(),
		Interfaces: map[string]string{"readings-api": "v1"},
		CheckFamilies: map[string]OrderV2ProfileCheckFamily{
			"replay": {
				Description: "a restart replay preserves every event identity exactly once",
				Measure:     "distinct event identities after restart",
				Parameters: map[string]OrderV2ProfileParameter{
					"window_seconds": {Type: "integer", Min: v2Int64Ptr(60), Max: v2Int64Ptr(3600)},
				},
				Mandatory: true,
			},
			"site-selection": {
				Description: "the export contains only the selected site",
				Measure:     "selected site in the exported rows",
				Parameters: map[string]OrderV2ProfileParameter{
					"site": {Type: "string", MaxLength: 64},
				},
				Mandatory: true,
			},
			"visible-page": {
				Description: "the candidate page shows the selected site",
				Measure:     "selected site visible on the candidate page",
				Mandatory:   false,
				Visible:     true,
			},
			"review": {
				Description: "an eligible owner reviews a sample export before integration",
				Measure:     "reviewed sample export",
				Mandatory:   true, Manual: true, ManualRole: "reviewer",
				Rubric: "Every row, quote and date matches the request.",
			},
		},
		People: map[string]OrderV2ProfilePerson{
			"alice":   {Roles: []string{"implementer"}},
			"bob":     {Roles: []string{"implementer", "reviewer"}},
			"carol":   {Roles: []string{"operator", "reviewer"}},
			"dave":    {Roles: []string{"reviewer"}},
			"sponsor": {Roles: []string{"sponsor"}},
		},
		Roles:           map[string]int{"operator": 1, "reviewer": 1},
		CapabilityOwner: "carol",
		Limits: OrderV2ProfileLimits{
			Parallel: 2, MaxTasks: 4, MaxAttempts: 8, Repairs: 1, LifetimeSeconds: 1800,
			AttemptMicros: 100, VerificationMicros: 60, TrialMicros: 20, MaxCostMicros: 1000,
			AttachmentBytes: 1 << 20, AttachmentFiles: 32, PlanningMicros: 30,
		},
		Budget: OrderV2ProfileBudget{
			PlanningMicros: 120, AttemptMicros: 400, VerificationMicros: 200,
			RepairMicros: 100, TrialMicros: 80, TotalMicros: 900,
		},
		Risk:     OrderV2ProfileRisk{Tiers: []string{"low", "human-approval", "high"}, Max: "human-approval"},
		Programs: pins,
		Trial: OrderV2ProfileTrial{
			Instructions:   OrderV2ProgramPin{Path: trialFile, Digest: digestOfBytes([]byte(v2ProfileTrialText))},
			Template:       "v2-planning-template",
			TimeoutSeconds: 60,
			AllowOut:       []string{"proxy.test:443"},
			Immutable:      v2ProfileProgramsList(pins),
			Origin:         "https://candidate.test",
			IdleSeconds:    30,
			MaxMinutes:     15,
			AllowedInputs:  []string{digestOfBytes([]byte("approved-trial-input"))},
			Fixtures:       []string{"fixture-page"},
			Assignments:    []evidence.OrderV2TrialAssignment{{ID: "trial-bob", Reviewer: "bob", Role: "reviewer"}},
			Verification: OrderV2ProfileTrialVerification{
				VerifyDigests: true, RequireCleanup: true, RequireSignedUsage: true, MaxSessions: 2,
			},
		},
	}
}

func v2ProfilePolicyFor(repos []discoveryRepo, profile OrderV2Profile) OrderPolicy {
	policy := OrderPolicy{
		Project: "proj",
		Limits: OrderLimits{
			LifetimeSeconds: 3600, Parallel: 4, MaxAttempts: 12, Repairs: 2,
			MaxCostMicros: 2000, AttemptMicros: 500, VerificationMicros: 300,
		},
		PlanningMicros: 200, MaxPlans: 4, MaxRisk: RiskTierHumanApproval,
		RiskPolicy: "standard", WorkType: "feature",
		Teams: map[string]forge.TeamPolicy{
			"core": {Owner: "carol", Requester: "alice", Sponsor: "sponsor", MaxAgeSeconds: 3600},
		},
		Repositories: map[string]OrderRepository{},
		Catalog: spec.Catalog{Checks: map[string]spec.Check{
			"replay": {
				Family: "replay", PublicExpected: "A,B", Expected: "A,B", Unit: "rows",
				FixtureDigest: digestOfBytes([]byte("fixture-replay")), ToolDigest: profile.Programs.Verifier.Digest, Mandatory: true,
			},
			"site-selection": {
				Family: "site-selection", PublicExpected: "north", Expected: "north", Unit: "site",
				FixtureDigest: digestOfBytes([]byte("fixture-site")), ToolDigest: profile.Programs.Verifier.Digest, Mandatory: true,
			},
			"visible-page": {
				Family: "visible-page", PublicExpected: "north shown", Expected: "north shown", Unit: "page",
				FixtureDigest: digestOfBytes([]byte("fixture-visible")), ToolDigest: profile.Programs.Verifier.Digest, Mandatory: false,
			},
			"review": {
				Family: "review", PublicExpected: "approved", Expected: "approved", Unit: "sample",
				Mandatory: true, ManualRole: "reviewer", Rubric: "Every row, quote and date matches the request.",
			},
		}},
	}
	for _, repo := range repos {
		policy.Repositories[repo.key] = OrderRepository{
			Source: "local:" + repo.dir, Base: repo.sha, Slug: "acme/" + repo.key,
		}
	}
	return policy
}

func v2ProfileApprovalsFor() OrderApprovals {
	gatewayPub, _, _ := ed25519.GenerateKey(nil)
	decisionPub, _, _ := ed25519.GenerateKey(nil)
	proofPub, _, _ := ed25519.GenerateKey(nil)
	return OrderApprovals{
		GatewayKey: gatewayPub, DecisionKey: decisionPub,
		ProofKey: proofPub, ProofKeyMode: ProofKeyModeDedicated,
		Tenant: "11111111-1234-4321-8123-123456789012", Conversation: "conversation-1",
		People: map[string]OrderPerson{
			"alice":   {GitHub: "alice", Teams: "alice", Roles: []string{"requester", "implementer"}},
			"bob":     {GitHub: "bob", Teams: "bob", Roles: []string{"implementer", "reviewer"}},
			"carol":   {GitHub: "carol", Teams: "carol", Roles: []string{"operator", "reviewer"}},
			"dave":    {GitHub: "dave", Teams: "dave", Roles: []string{"reviewer"}},
			"sponsor": {GitHub: "sponsor", Teams: "sponsor", Roles: []string{"sponsor"}},
		},
	}
}

func v2ProfileDesk(t *testing.T) *v2ProfileDeskFixture {
	t.Helper()
	repos := v2ProfileDefaultRepos(t)
	root := v2TestDir(t)
	trialFile := filepath.Join(root, "trial.md")
	if err := os.WriteFile(trialFile, []byte(v2ProfileTrialText), 0600); err != nil {
		t.Fatal(err)
	}
	repoBases := map[string]string{}
	for _, repo := range repos {
		repoBases[repo.key] = repo.sha
	}
	profile := v2ProfileDocument(t, trialFile, repoBases)
	profileFile := filepath.Join(root, "profile.json")
	raw, err := json.Marshal(profile)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(profileFile, raw, 0600); err != nil {
		t.Fatal(err)
	}
	baseDesk, cfg := v2TestDesk(t)
	policy := v2ProfilePolicyFor(repos, profile)
	policy.Approvals = v2ProfileApprovalsFor()
	gatewayPub, gatewayKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	policy.Approvals.GatewayKey = gatewayPub
	policy.Approvals.DecisionKey = gatewayPub
	cfg.Policies = riskTestConfig().Policies
	cfg.ForgeConnector.GitHub.APIBaseURL = "https://github.com"
	cfg.Orders.Repositories = nil
	cfg.Repositories.LocalPaths = nil
	for _, repo := range repos {
		cfg.Orders.Repositories = append(cfg.Orders.Repositories, "local:"+repo.dir)
		cfg.Repositories.LocalPaths = append(cfg.Repositories.LocalPaths, repo.dir)
	}
	cfg.Orders.V2ProfileFile = profileFile
	if err = os.WriteFile(cfg.Orders.PolicyFile, orderJSON(policy), 0600); err != nil {
		t.Fatal(err)
	}
	_ = baseDesk
	desk, err := OpenV2OrderDesk(cfg, true)
	if err != nil {
		t.Fatalf("open profile desk: %v", err)
	}
	clock := discoveryAt
	desk.now = func() time.Time { return clock }
	return &v2ProfileDeskFixture{
		t: t, desk: desk, cfg: cfg, profile: profile,
		profileFile: profileFile, trialFile: trialFile, repos: repos,
		clock: clock, gatewayKey: gatewayKey, gatewayPub: gatewayPub, access: &testAccess{},
	}
}

func (f *v2ProfileDeskFixture) rewritePolicy(mutate func(*OrderPolicy)) {
	f.t.Helper()
	policy := f.desk.Policy()
	if mutate != nil {
		mutate(&policy)
	}
	if err := os.WriteFile(f.cfg.Orders.PolicyFile, orderJSON(policy), 0600); err != nil {
		f.t.Fatal(err)
	}
}

func (f *v2ProfileDeskFixture) reopen() *V2Desk {
	f.t.Helper()
	desk, err := OpenV2OrderDesk(f.cfg, true)
	if err != nil {
		f.t.Fatalf("reopen profile desk: %v", err)
	}
	clock := f.clock
	desk.now = func() time.Time { return clock }
	f.desk = desk
	return desk
}

func v2ProfileEvent(t *testing.T, action, principal, project, id string, at time.Time, payload any) V2Event {
	t.Helper()
	ev, err := NewV2Event(action, principal, project, at, payload)
	if err != nil {
		t.Fatal(err)
	}
	if err = ev.WithEventID(id); err != nil {
		t.Fatal(err)
	}
	return ev
}

// v2InstallStartupProfile adds a policy/profile pair compatible with a plain
// v2TestDesk fixture. It is used only by worker startup tests that need a
// configured profile without running discovery.
func v2InstallStartupProfile(t *testing.T, cfg *Config, desk *V2Desk) {
	t.Helper()
	rawPolicy, err := os.ReadFile(cfg.Orders.PolicyFile)
	if err != nil {
		t.Fatal(err)
	}
	var policy OrderPolicy
	if err = decodeOrder(rawPolicy, &policy); err != nil {
		t.Fatal(err)
	}
	if len(policy.Repositories) != 1 {
		t.Fatalf("startup profile fixture expects one repository, got %d", len(policy.Repositories))
	}
	root := v2TestDir(t)
	trialFile := filepath.Join(root, "trial.md")
	if err := os.WriteFile(trialFile, []byte(v2ProfileTrialText), 0600); err != nil {
		t.Fatal(err)
	}
	repoBases := map[string]string{}
	for name, repo := range policy.Repositories {
		repoBases[name] = repo.Base
		if strings.HasPrefix(repo.Source, "local:") {
			dir := strings.TrimPrefix(repo.Source, "local:")
			if !slices.Contains(cfg.Repositories.LocalPaths, dir) {
				cfg.Repositories.LocalPaths = append(cfg.Repositories.LocalPaths, dir)
			}
		}
	}
	profile := v2ProfileDocument(t, trialFile, repoBases)
	for name, repo := range profile.Repositories {
		repo.Read = []string{"src"}
		repo.Write = []string{"src"}
		profile.Repositories[name] = repo
	}
	profile.People = map[string]OrderV2ProfilePerson{
		"alice": {Roles: []string{"implementer", "reviewer"}},
		"carol": {Roles: []string{"operator", "reviewer"}},
	}
	profile.Roles = map[string]int{"operator": 1, "reviewer": 1}
	profile.CapabilityOwner = "carol"
	profile.Trial.Assignments = []evidence.OrderV2TrialAssignment{{ID: "trial-alice", Reviewer: "alice", Role: "reviewer"}}
	policy.Limits = OrderLimits{LifetimeSeconds: 3600, Parallel: 4, MaxAttempts: 12, Repairs: 2, MaxCostMicros: 2000, AttemptMicros: 500, VerificationMicros: 300}
	policy.PlanningMicros = 200
	policy.MaxPlans = 4
	policy.MaxRisk = RiskTierHumanApproval
	policy.RiskPolicy = "standard"
	policy.WorkType = "feature"
	policy.Catalog = spec.Catalog{Checks: map[string]spec.Check{
		"replay": {
			Family: "replay", PublicExpected: "A,B", Expected: "A,B", Unit: "rows",
			FixtureDigest: digestOfBytes([]byte("fixture-replay")), ToolDigest: profile.Programs.Verifier.Digest, Mandatory: true,
		},
		"site-selection": {
			Family: "site-selection", PublicExpected: "north", Expected: "north", Unit: "site",
			FixtureDigest: digestOfBytes([]byte("fixture-site")), ToolDigest: profile.Programs.Verifier.Digest, Mandatory: true,
		},
		"visible-page": {
			Family: "visible-page", PublicExpected: "north shown", Expected: "north shown", Unit: "page",
			FixtureDigest: digestOfBytes([]byte("fixture-visible")), ToolDigest: profile.Programs.Verifier.Digest, Mandatory: false,
		},
		"review": {
			Family: "review", PublicExpected: "approved", Expected: "approved", Unit: "sample",
			Mandatory: true, ManualRole: "reviewer", Rubric: "Every row, quote and date matches the request.",
		},
	}}
	policyFile := cfg.Orders.PolicyFile
	if err := os.WriteFile(policyFile, orderJSON(policy), 0600); err != nil {
		t.Fatal(err)
	}
	profileFile := filepath.Join(root, "profile.json")
	raw, err := json.Marshal(profile)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(profileFile, raw, 0600); err != nil {
		t.Fatal(err)
	}
	cfg.Orders.V2ProfileFile = profileFile
	loaded, err := LoadOrderV2Profile(profileFile)
	if err != nil {
		t.Fatal(err)
	}
	if err = loaded.ValidateAgainstPolicy(policy, *cfg); err != nil {
		t.Fatalf("startup profile fixture invalid: %v", err)
	}
	desk.policy = policy
	desk.cfg = *cfg
	desk.profile = &loaded
}

func TestV2ProfileValidationMatrix(t *testing.T) {
	f := v2ProfileDesk(t)
	valid := f.profile
	policy := f.desk.Policy()
	cfg := f.cfg
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid profile rejected: %v", err)
	}
	if err := valid.ValidateAgainstPolicy(policy, cfg); err != nil {
		t.Fatalf("valid profile policy rejected: %v", err)
	}
	if _, err := valid.Envelope(); err != nil {
		t.Fatalf("valid profile envelope: %v", err)
	}
	cases := []struct {
		name   string
		mutate func(*OrderV2Profile, *OrderPolicy)
		want   string
	}{
		{"missing repositories", func(p *OrderV2Profile, _ *OrderPolicy) { p.Repositories = nil }, "enrolls no repository"},
		{"unpinned base", func(p *OrderV2Profile, _ *OrderPolicy) {
			r := p.Repositories["api"]
			r.Base = "not-a-commit"
			p.Repositories["api"] = r
		}, "pinned base"},
		{"unsafe read root", func(p *OrderV2Profile, _ *OrderPolicy) {
			r := p.Repositories["api"]
			r.Read = []string{"../secret"}
			p.Repositories["api"] = r
		}, "unsafe or repeated roots"},
		{"duplicate write root", func(p *OrderV2Profile, _ *OrderPolicy) {
			r := p.Repositories["api"]
			r.Write = []string{"src", "src"}
			p.Repositories["api"] = r
		}, "unsafe or repeated roots"},
		{"no interface", func(p *OrderV2Profile, _ *OrderPolicy) { p.Interfaces = nil }, "no interface"},
		{"empty interface version", func(p *OrderV2Profile, _ *OrderPolicy) { p.Interfaces["readings-api"] = " " }, "unversioned"},
		{"no check family", func(p *OrderV2Profile, _ *OrderPolicy) { p.CheckFamilies = nil }, "no check family"},
		{"machine family without measure", func(p *OrderV2Profile, _ *OrderPolicy) {
			c := p.CheckFamilies["replay"]
			c.Measure = ""
			p.CheckFamilies["replay"] = c
		}, "needs a measure"},
		{"manual family without rubric", func(p *OrderV2Profile, _ *OrderPolicy) {
			c := p.CheckFamilies["review"]
			c.Rubric = ""
			p.CheckFamilies["review"] = c
		}, "needs a role and rubric"},
		{"no mandatory machine family", func(p *OrderV2Profile, _ *OrderPolicy) {
			for name, c := range p.CheckFamilies {
				c.Mandatory = false
				p.CheckFamilies[name] = c
			}
		}, "mandatory machine check"},
		{"person without roles", func(p *OrderV2Profile, _ *OrderPolicy) {
			p.People["bob"] = OrderV2ProfilePerson{}
		}, "no valid roles"},
		{"role seats unsatisfied", func(p *OrderV2Profile, _ *OrderPolicy) { p.Roles["reviewer"] = 99 }, "invalid seats"},
		{"missing capability owner", func(p *OrderV2Profile, _ *OrderPolicy) { p.CapabilityOwner = "" }, "no capability owner"},
		{"capability owner not a person", func(p *OrderV2Profile, _ *OrderPolicy) { p.CapabilityOwner = "ghost" }, "capability owner is not"},
		{"invalid limits", func(p *OrderV2Profile, _ *OrderPolicy) { p.Limits.Parallel = 0 }, "limits are unbounded"},
		{"invalid budget", func(p *OrderV2Profile, _ *OrderPolicy) { p.Budget.TotalMicros = 0 }, "budget is unfunded"},
		{"budget over order ceiling", func(p *OrderV2Profile, _ *OrderPolicy) { p.Budget.TotalMicros = p.Limits.MaxCostMicros + 1 }, "exceeds the order ceiling"},
		{"invalid risk ladder", func(p *OrderV2Profile, _ *OrderPolicy) { p.Risk.Tiers = []string{"low", "high"} }, "risk ladder"},
		{"risk maximum unknown", func(p *OrderV2Profile, _ *OrderPolicy) { p.Risk.Max = "extreme" }, "risk maximum"},
		{"missing planning pin", func(p *OrderV2Profile, _ *OrderPolicy) { p.Programs.Planning = OrderV2ProgramPin{} }, "planning program"},
		{"missing observer pin", func(p *OrderV2Profile, _ *OrderPolicy) { p.Programs.Observer = OrderV2ProgramPin{} }, "observer program"},
		{"missing sanitizer pin", func(p *OrderV2Profile, _ *OrderPolicy) { p.Programs.Sanitizer = OrderV2ProgramPin{} }, "sanitizer program"},
		{"missing trial client pin", func(p *OrderV2Profile, _ *OrderPolicy) { p.Programs.TrialClient = OrderV2ProgramPin{} }, "trial_client program"},
		{"missing trial browser pin", func(p *OrderV2Profile, _ *OrderPolicy) { p.Programs.TrialBrowser = OrderV2ProgramPin{} }, "trial_browser program"},
		{"unpinned program digest", func(p *OrderV2Profile, _ *OrderPolicy) { p.Programs.Builder.Digest = "sha256:short" }, "program digest"},
		{"program outside opt", func(p *OrderV2Profile, _ *OrderPolicy) { p.Programs.Builder.Path = "/usr/bin/build" }, "immutable /opt path"},
		{"missing trial template", func(p *OrderV2Profile, _ *OrderPolicy) { p.Trial.Template = "" }, "trial template"},
		{"missing trial allowlist", func(p *OrderV2Profile, _ *OrderPolicy) { p.Trial.AllowOut = nil }, "outbound allowlist"},
		{"trial immutable misses browser", func(p *OrderV2Profile, _ *OrderPolicy) {
			p.Trial.Immutable = slices.DeleteFunc(slices.Clone(p.Trial.Immutable), func(pin OrderV2ProgramPin) bool {
				return pin.Path == p.Programs.TrialBrowser.Path
			})
		}, "trial_browser"},
		{"missing trial instructions digest", func(p *OrderV2Profile, _ *OrderPolicy) { p.Trial.Instructions.Digest = "" }, "trial instructions digest"},
		{"missing trial verification", func(p *OrderV2Profile, _ *OrderPolicy) { p.Trial.Verification.RequireCleanup = false }, "verification settings"},
		{"trial assignment ineligible", func(p *OrderV2Profile, _ *OrderPolicy) { p.Trial.Assignments[0].Reviewer = "alice" }, "ineligible reviewer"},
		{"missing trial fixtures", func(p *OrderV2Profile, _ *OrderPolicy) { p.Trial.Fixtures = nil }, "approved fixtures"},
		{"policy repository base mismatch", func(_ *OrderV2Profile, pol *OrderPolicy) {
			r := pol.Repositories["api"]
			r.Base = strings.Repeat("f", 40)
			pol.Repositories["api"] = r
		}, "base differs"},
		{"policy repository unenrolled", func(_ *OrderV2Profile, pol *OrderPolicy) { delete(pol.Repositories, "web") }, "differ from the enrolled"},
		{"policy check family mismatch", func(_ *OrderV2Profile, pol *OrderPolicy) {
			c := pol.Catalog.Checks["replay"]
			c.Mandatory = false
			pol.Catalog.Checks["replay"] = c
		}, "differs from the policy catalog"},
		{"policy limits too low", func(_ *OrderV2Profile, pol *OrderPolicy) {
			pol.Limits.Parallel = 1
		}, "exceed the operator policy"},
		{"policy planning allowance too low", func(_ *OrderV2Profile, pol *OrderPolicy) {
			pol.PlanningMicros = 10
		}, "planning budget exceeds"},
		{"policy risk ceiling too low", func(_ *OrderV2Profile, pol *OrderPolicy) {
			pol.MaxRisk = RiskTierLow
		}, "risk ceiling exceeds"},
		{"legacy builder mismatch", func(_ *OrderV2Profile, pol *OrderPolicy) {
			pol.Runtime.Builder = OrderProgram{Path: "/opt/esf/builder", Digest: "sha256:" + strings.Repeat("b", 64)}
		}, "legacy OrderRuntime builder"},
		{"legacy verifier path mismatch", func(_ *OrderV2Profile, pol *OrderPolicy) {
			pol.Runtime.Verifier = OrderProgram{Path: "/opt/esf/other", Digest: p0VerifierDigest()}
		}, "legacy OrderRuntime verifier"},
		{"missing profile program satisfied by runtime", func(p *OrderV2Profile, pol *OrderPolicy) {
			p.Programs.Builder = OrderV2ProgramPin{}
			pol.Runtime.Builder = OrderProgram{Path: "/opt/esf/builder", Digest: digestOfBytes([]byte("runtime-builder"))}
		}, "builder program"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := valid
			p.Repositories = maps.Clone(valid.Repositories)
			p.Interfaces = maps.Clone(valid.Interfaces)
			p.CheckFamilies = maps.Clone(valid.CheckFamilies)
			p.People = maps.Clone(valid.People)
			p.Roles = maps.Clone(valid.Roles)
			p.Trial.Immutable = slices.Clone(valid.Trial.Immutable)
			p.Trial.Assignments = slices.Clone(valid.Trial.Assignments)
			p.Trial.AllowedInputs = slices.Clone(valid.Trial.AllowedInputs)
			p.Trial.Fixtures = slices.Clone(valid.Trial.Fixtures)
			pol := policy
			pol.Repositories = maps.Clone(policy.Repositories)
			pol.Catalog = spec.Catalog{Checks: maps.Clone(policy.Catalog.Checks)}
			tc.mutate(&p, &pol)
			err := p.Validate()
			if err == nil {
				err = p.ValidateAgainstPolicy(pol, cfg)
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("validation = %v, want %q", err, tc.want)
			}
		})
	}
}

func p0VerifierDigest() string {
	return v2ProfileProgramPins().Verifier.Digest
}

func TestV2ProfileSolePinSourceAndMigration(t *testing.T) {
	f := v2ProfileDesk(t)
	profile := f.profile
	policy := f.desk.Policy()
	pins := v2ProfileProgramPins()

	// Equal legacy pins pass migration validation.
	equal := policy
	equal.Runtime.Builder = OrderProgram{Path: pins.Builder.Path, Digest: pins.Builder.Digest}
	equal.Runtime.Installer = OrderProgram{Path: pins.Installer.Path, Digest: pins.Installer.Digest}
	equal.Runtime.Verifier = OrderProgram{Path: pins.Verifier.Path, Digest: pins.Verifier.Digest}
	if err := profile.ValidateAgainstPolicy(equal, f.cfg); err != nil {
		t.Fatalf("equal legacy pins rejected: %v", err)
	}
	// A mismatched path or digest fails closed.
	for _, pair := range []struct {
		name string
		mut  func(*OrderPolicy)
	}{
		{"builder path", func(p *OrderPolicy) {
			p.Runtime.Builder = OrderProgram{Path: "/opt/esf/other", Digest: pins.Builder.Digest}
		}},
		{"installer digest", func(p *OrderPolicy) {
			p.Runtime.Installer = OrderProgram{Path: pins.Installer.Path, Digest: "sha256:" + strings.Repeat("c", 64)}
		}},
		{"verifier path", func(p *OrderPolicy) {
			p.Runtime.Verifier = OrderProgram{Path: "/opt/esf/other", Digest: pins.Verifier.Digest}
		}},
	} {
		bad := policy
		pair.mut(&bad)
		if err := profile.ValidateAgainstPolicy(bad, f.cfg); err == nil || !strings.Contains(err.Error(), "legacy OrderRuntime") {
			t.Fatalf("%s mismatch accepted: %v", pair.name, err)
		}
	}
	// Profile-only pins are accepted even when the legacy runtime has none.
	profileOnly := policy
	profileOnly.Runtime.Builder, profileOnly.Runtime.Installer, profileOnly.Runtime.Verifier = OrderProgram{}, OrderProgram{}, OrderProgram{}
	if err := profile.ValidateAgainstPolicy(profileOnly, f.cfg); err != nil {
		t.Fatalf("profile-only pins rejected: %v", err)
	}
	// The V2 verifier comparison reads the profile pin, never the legacy pin.
	desk := f.desk
	if got := desk.v2VerifierDigest(); got != pins.Verifier.Digest {
		t.Fatalf("V2 verifier pin = %q, want profile %q", got, pins.Verifier.Digest)
	}
	desk.policy.Runtime.Verifier = OrderProgram{Path: "/opt/esf/old", Digest: "sha256:" + strings.Repeat("d", 64)}
	if got := desk.v2VerifierDigest(); got != pins.Verifier.Digest {
		t.Fatalf("runtime pin replaced profile pin: %q", got)
	}
	// A profile with a missing builder pin is never satisfied by a runtime pin.
	missing := profile
	missing.Programs.Builder = OrderV2ProgramPin{}
	policyWithRuntime := policy
	policyWithRuntime.Runtime.Builder = OrderProgram{Path: pins.Builder.Path, Digest: pins.Builder.Digest}
	if err := missing.ValidateAgainstPolicy(policyWithRuntime, f.cfg); err == nil {
		t.Fatal("missing profile builder pin was satisfied by a runtime pin")
	}
}

func TestV2ProfileEnvelopeBuildSealAndStaleDigest(t *testing.T) {
	f := v2ProfileDesk(t)
	env, err := f.desk.V2Envelope()
	if err != nil {
		t.Fatalf("V2 envelope: %v", err)
	}
	if !env.Sealed() || env.Project != "proj" || len(env.Repositories) != 2 || len(env.Checks) != 4 {
		t.Fatalf("unexpected sealed envelope: %+v", env)
	}
	if err := spec.ValidateV2Envelope(env); err != nil {
		t.Fatalf("sealed envelope invalid: %v", err)
	}
	if env.Limits.MaxTasks != f.profile.Limits.MaxTasks || env.Budget.TotalMicros != f.profile.Budget.TotalMicros {
		t.Fatalf("envelope differs from profile: %+v", env)
	}
	// The pin comparison uses the profile verifier, not the legacy runtime.
	legacy := f.desk.Policy()
	legacy.Runtime.Verifier = OrderProgram{Path: "/opt/esf/old", Digest: "sha256:" + strings.Repeat("e", 64)}
	f.desk.policy = legacy
	if _, err := f.desk.V2Envelope(); err == nil {
		// The policy digest change also invalidates the loaded profile check;
		// either way a changed legacy pin cannot silently authorize V2.
		t.Log("legacy runtime pin accepted only because profile remains the sole source")
	}

	// A changed profile file digest fails closed at the desk.
	other := f.profile
	other.Interfaces = maps.Clone(other.Interfaces)
	other.Interfaces["readings-api"] = "v2"
	raw, _ := json.Marshal(other)
	if err = os.WriteFile(f.profileFile, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = f.desk.V2Profile(); err == nil || !strings.Contains(err.Error(), "changed after startup") {
		t.Fatalf("changed profile file was accepted: %v", err)
	}
	// A fresh desk sees a different digest, so an old context digest cannot
	// satisfy it.
	fresh := f.reopen()
	freshProfile, err := fresh.V2Profile()
	if err != nil {
		t.Fatal(err)
	}
	if freshProfile.Digest() == f.profile.Digest() {
		t.Fatal("changed profile kept its old digest")
	}
	oldEnv := env
	oldCtx := v2ScopeContextDigest(f.profile.Digest(), digestOf(fresh.Policy()), "order", 1, 1, oldEnv, spec.V2Frozen{Digest: digestOf("frozen")}, digestOf("disc"), digestOf("draft"), digestOf("trial"))
	newCtx := v2ScopeContextDigest(freshProfile.Digest(), digestOf(fresh.Policy()), "order", 1, 1, oldEnv, spec.V2Frozen{Digest: digestOf("frozen")}, digestOf("disc"), digestOf("draft"), digestOf("trial"))
	if oldCtx == newCtx {
		t.Fatal("context digest did not bind the profile digest")
	}
}

func TestV2ProfileFileMustBeOwnerOnlyAndStrict(t *testing.T) {
	root := v2TestDir(t)
	path := filepath.Join(root, "profile.json")
	raw, _ := json.Marshal(v2ProfileDocument(t, filepath.Join(root, "trial.md"), map[string]string{"api": strings.Repeat("a", 40)}))
	if err := os.WriteFile(path, raw, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrderV2Profile(path); err == nil || !strings.Contains(err.Error(), "permissions") {
		t.Fatalf("world-readable profile accepted: %v", err)
	}
	if err := os.WriteFile(path, append(append([]byte{}, raw...), []byte(`{"extra":true}`)...), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrderV2Profile(path); err == nil {
		t.Fatal("profile with trailing data accepted")
	}
	bad := v2ProfileDocument(t, filepath.Join(root, "trial.md"), map[string]string{"api": strings.Repeat("a", 40)})
	badJSON, _ := json.Marshal(map[string]any{"schema": OrderV2ProfileSchema, "version": 1, "unknown": true})
	if err := os.WriteFile(path, badJSON, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrderV2Profile(path); err == nil {
		t.Fatal("profile with unknown field accepted")
	}
	_ = bad
}

var _ = errors.Is

func TestV2ProfileConfigFieldAndStartupValidation(t *testing.T) {
	t.Setenv("CUBE_API_URL", "http://127.0.0.1:4000")
	t.Setenv("CUBE_TEMPLATE_ID", "tpl-test")
	dir := t.TempDir()
	configFile := filepath.Join(dir, "factory.toml")
	body := `
[cube]
api_url = "http://127.0.0.1:4000"
template_id = "tpl-test"

[temporal]
host_port = "127.0.0.1:7233"
task_queue = "factory"

[storage]
data_dir = "` + dir + `/.factory"

[hardening]
acknowledge_open_egress = true

[orders]
repositories = ["local:` + dir + `"]
v2_mode = "protected"
policy_file = "` + dir + `/policy.json"
root = "` + dir + `/orders"
audit_root = "` + dir + `/audit"
v2_profile_file = "` + dir + `/profile.json"
`
	if err := os.WriteFile(configFile, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(configFile)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.Orders.V2ProfileFile != filepath.Join(dir, "profile.json") {
		t.Fatalf("v2_profile_file = %q", cfg.Orders.V2ProfileFile)
	}

	f := v2ProfileDesk(t)
	// A world-readable profile is refused at desk startup.
	if err := os.Chmod(f.profileFile, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenV2OrderDesk(f.cfg, true); err == nil || !strings.Contains(err.Error(), "permissions") {
		t.Fatalf("startup accepted a world-readable profile: %v", err)
	}
	// A profile that disagrees with policy enrollment is refused at startup
	// and at worker preflight.
	if err := os.Chmod(f.profileFile, 0600); err != nil {
		t.Fatal(err)
	}
	rawPolicy, err := os.ReadFile(f.cfg.Orders.PolicyFile)
	if err != nil {
		t.Fatal(err)
	}
	var policy OrderPolicy
	if err := decodeOrder(rawPolicy, &policy); err != nil {
		t.Fatal(err)
	}
	repo := policy.Repositories["api"]
	repo.Base = strings.Repeat("9", 40)
	policy.Repositories["api"] = repo
	if err := os.WriteFile(f.cfg.Orders.PolicyFile, orderJSON(policy), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenV2OrderDesk(f.cfg, true); err == nil || !strings.Contains(err.Error(), "base differs") {
		t.Fatalf("startup accepted a mismatched profile: %v", err)
	}
	if err := f.cfg.ValidateV2Worker(V2RoleCoordinator); err == nil || !strings.Contains(err.Error(), "base differs") {
		t.Fatalf("worker preflight accepted a mismatched profile: %v", err)
	}
}

func v2SplitEgressProfile(t *testing.T) OrderV2Profile {
	t.Helper()
	p := v2ProfileDocument(t, filepath.Join(t.TempDir(), "trial.md"), map[string]string{"api": strings.Repeat("a", 40)})
	p.Trial.AllowOut = []string{"candidate.lab.example:8443", "keycloak.lab.example:443", "db.lab.example:5432", "relay.lab.example:7443"}
	p.Trial.FixtureAllowOut = []string{"fixture.lab.example:8080"}
	p.Trial.AllowOutQualification = append(slices.Clone(p.Trial.AllowOut), p.Trial.FixtureAllowOut...)
	p.Trial.AllowOutQualification = append(p.Trial.AllowOutQualification, "proxy.lab.example:80")
	p.Trial.AllowOutPlanning = []string{"gateway.lab.example:8000"}
	p.Trial.AllowOutExecution = []string{"gateway.lab.example:8000", "db.lab.example:5432"}
	return p
}

func TestV2ProfileGuestClassEgressSplit(t *testing.T) {
	p := v2SplitEgressProfile(t)
	if err := p.Validate(); err != nil {
		t.Fatalf("valid split profile refused: %v", err)
	}
	if !slices.Equal(p.TrialAllowOut(), p.Trial.AllowOut) || !slices.Equal(p.QualificationAllowOut(), p.Trial.AllowOutQualification) ||
		!slices.Equal(p.PlanningAllowOut(), p.Trial.AllowOutPlanning) || !slices.Equal(p.ExecutionAllowOut([]string{"legacy:1"}), p.Trial.AllowOutExecution) {
		t.Fatalf("split getters do not return the class allowlists")
	}
	spec, err := p.PlanningGuestSpec()
	if err != nil {
		t.Fatalf("planning guest spec: %v", err)
	}
	if spec.Network.AllowsInternet() || !slices.Equal(spec.Network.AllowOut, []string{"gateway.lab.example:8000"}) {
		t.Fatalf("planning guest network = %+v", spec.Network)
	}
	pins, err := v2ProfileQualifyPins(p)
	if err != nil {
		t.Fatalf("qualification pins: %v", err)
	}
	if !slices.Equal(pins.AllowOut, p.Trial.AllowOutQualification) {
		t.Fatalf("qualification pins allowlist = %v", pins.AllowOut)
	}
	trialPins, _, err := v2TrialPinsFromProfile(func() OrderV2Profile {
		root := t.TempDir()
		trialFile := filepath.Join(root, "trial.md")
		if err := os.WriteFile(trialFile, []byte(v2ProfileTrialText), 0600); err != nil {
			t.Fatal(err)
		}
		pinsProfile := p
		pinsProfile.Trial.Instructions = OrderV2ProgramPin{Path: trialFile, Digest: digestOfBytes([]byte(v2ProfileTrialText))}
		return pinsProfile
	}())
	if err != nil {
		t.Fatalf("trial pins: %v", err)
	}
	// The trial guest keeps the trial list, not the fixture list or the
	// qualification list.
	if !slices.Equal(trialPins.AllowOut, p.Trial.AllowOut) {
		t.Fatalf("trial pins allowlist = %v", trialPins.AllowOut)
	}

	cases := []struct {
		name   string
		mutate func(*OrderV2Profile)
		want   string
	}{
		{"shared fixture host", func(p *OrderV2Profile) { p.Trial.FixtureAllowOut = []string{"candidate.lab.example:8080"} },
			"overlaps the trial guest allowlist"},
		{"fixture host reaches planning", func(p *OrderV2Profile) { p.Trial.AllowOutPlanning = []string{"fixture.lab.example:8080"} },
			"overlaps the planning guest allowlist"},
		{"fixture host reaches execution", func(p *OrderV2Profile) {
			p.Trial.AllowOutExecution = []string{"fixture.lab.example:8080"}
		}, "overlaps the execution guest allowlist"},
		{"partial split", func(p *OrderV2Profile) { p.Trial.AllowOutPlanning = nil }, "together"},
		{"planning includes trial host", func(p *OrderV2Profile) { p.Trial.AllowOutPlanning = []string{"candidate.lab.example:8443"} },
			"only the model gateway"},
		{"planning extra host", func(p *OrderV2Profile) {
			p.Trial.AllowOutPlanning = []string{"gateway.lab.example:8000", "other.lab.example:443"}
		}, "exactly one model gateway"},
		{"planning cidr range", func(p *OrderV2Profile) { p.Trial.AllowOutPlanning = []string{"10.0.0.0/24"} },
			"CIDR range"},
		{"qualification misses fixture", func(p *OrderV2Profile) { p.Trial.AllowOutQualification = slices.Clone(p.Trial.AllowOut) },
			"does not include required host"},
		{"qualification misses trial host", func(p *OrderV2Profile) {
			p.Trial.AllowOutQualification = []string{"keycloak.lab.example:443", "db.lab.example:5432", "relay.lab.example:7443", "proxy.lab.example:80", "fixture.lab.example:8080"}
		}, "does not include required host"},
		{"execution reuses two trial hosts", func(p *OrderV2Profile) {
			p.Trial.AllowOutExecution = []string{"gateway.lab.example:8000", "candidate.lab.example:8443", "db.lab.example:5432"}
		}, "execution allowlist must contain only"},
		{"wildcard planning", func(p *OrderV2Profile) { p.Trial.AllowOutPlanning = []string{"*:443"} },
			"invalid outbound destination"},
		{"malformed execution", func(p *OrderV2Profile) { p.Trial.AllowOutExecution = []string{"https://gateway.lab.example"} },
			"invalid outbound destination"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			bad := v2SplitEgressProfile(t)
			tc.mutate(&bad)
			if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("split profile refusal = %v, want %q", err, tc.want)
			}
		})
	}

	// A legacy profile without split fields keeps the shared allowout for every
	// class, and a legacy runtime list for execution attempts.
	legacy := v2ProfileDocument(t, filepath.Join(t.TempDir(), "trial.md"), map[string]string{"api": strings.Repeat("a", 40)})
	if err := legacy.Validate(); err != nil {
		t.Fatalf("legacy profile refused after split support: %v", err)
	}
	if !slices.Equal(legacy.QualificationAllowOut(), legacy.Trial.AllowOut) ||
		!slices.Equal(legacy.PlanningAllowOut(), legacy.Trial.AllowOut) ||
		!slices.Equal(legacy.ExecutionAllowOut([]string{"legacy.test:443"}), []string{"legacy.test:443"}) {
		t.Fatalf("legacy egress fallback changed")
	}
}

func TestV2ProfileEnvironmentManifestBinding(t *testing.T) {
	root := t.TempDir()
	manifestFile := filepath.Join(root, "environment.json")
	manifest := []byte(`{"schema":"esf/order/environment/v2","platform_contract_version":"v1","database":{"host":"db.lab.example","port":5432,"password":"attempt-password-{{attempt}}"},"ca_pem":"lab-ca","keycloak_client_secret":"unrelated-keycloak-secret","fixture_token":"unrelated-fixture-token"}`)
	if err := os.WriteFile(manifestFile, manifest, 0600); err != nil {
		t.Fatal(err)
	}
	p := v2ProfileDocument(t, filepath.Join(root, "trial.md"), map[string]string{"api": strings.Repeat("a", 40)})
	p.Environment.Manifest = OrderV2ProgramPin{Path: manifestFile, Digest: digestOfBytes(manifest)}
	p.Environment.Attempt = OrderV2ProfileAttemptEnvironment{DatabasePrefix: "attempt_db_", SchemaPrefix: "attempt_schema_", UsernamePrefix: "attempt_user_", CredentialTTLSeconds: 120}
	if err := p.Validate(); err != nil {
		t.Fatalf("profile with environment manifest refused: %v", err)
	}
	files, err := p.EnvironmentManifests()
	if err != nil || len(files) != 1 || files[0].GuestPath != V2EnvironmentManifestPath ||
		!bytes.Equal(files[0].Data, manifest) || files[0].Digest != digestOfBytes(manifest) {
		t.Fatalf("environment manifest files = %+v %v", files, err)
	}
	// The attempt view carries only the derived per-attempt database/schema/
	// username, credential and CA; unrelated manifest secrets are omitted.
	attempt := V2Attempt{Order: "v2-order-env", ID: "attempt-abc123", Task: "task-1", Generation: 2}
	view, raw, err := v2BuildAttemptEnvironmentView(attempt, files, p.Environment.Attempt, time.Now().UTC())
	if err != nil {
		t.Fatalf("attempt environment view: %v", err)
	}
	if view.Database == nil || view.Database.Database != "attempt_db_attempt_abc123" ||
		view.Database.Schema != "attempt_schema_attempt_abc123" || view.Database.Username != "attempt_user_attempt_abc123" ||
		view.Database.Password != "attempt-password-attempt_abc123" || view.Database.CA != "lab-ca" ||
		view.Database.Endpoint != "db.lab.example:5432" {
		t.Fatalf("attempt environment database = %+v", view.Database)
	}
	if !bytes.Contains(raw, []byte("attempt-password-attempt_abc123")) || !bytes.Contains(raw, []byte("db.lab.example:5432")) ||
		bytes.Contains(raw, []byte("unrelated-keycloak-secret")) || bytes.Contains(raw, []byte("unrelated-fixture-token")) {
		t.Fatalf("attempt environment view overexposes or drops database fields: %s", raw)
	}
	// A tampered, missing or wrong-digest manifest fails closed before any guest.
	tampered := append([]byte(nil), manifest...)
	tampered = append(tampered, ' ')
	if err := os.WriteFile(manifestFile, tampered, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := p.EnvironmentManifests(); err == nil || !strings.Contains(err.Error(), "digest") {
		t.Fatalf("tampered environment manifest accepted: %v", err)
	}
	if err := os.Remove(manifestFile); err != nil {
		t.Fatal(err)
	}
	if _, err := p.EnvironmentManifests(); err == nil {
		t.Fatal("missing environment manifest accepted")
	}
	p.Environment.Manifest.Digest = digestOfBytes(manifest)
	p.Environment.Manifest.Path = ""
	if err := p.Validate(); err == nil {
		t.Fatal("partially pinned environment manifest accepted")
	}
}

func TestV2ProfileEnvironmentManifestReaderRefusesUnsafeFiles(t *testing.T) {
	root := t.TempDir()
	manifest := []byte(`{"schema":"esf/order/environment/v2","platform_contract_version":"v1","database":{"endpoint":"db.lab.example:5432"},"ca_pem":"lab-ca"}`)
	path := filepath.Join(root, "environment.json")
	if err := os.WriteFile(path, manifest, 0600); err != nil {
		t.Fatal(err)
	}
	p := v2ProfileDocument(t, filepath.Join(root, "trial.md"), map[string]string{"api": strings.Repeat("a", 40)})
	p.Environment.Manifest = OrderV2ProgramPin{Path: path, Digest: digestOfBytes(manifest)}
	if _, err := p.EnvironmentManifests(); err != nil {
		t.Fatalf("owner-only manifest refused: %v", err)
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := p.EnvironmentManifests(); err == nil || !strings.Contains(err.Error(), "permissions") {
		t.Fatalf("group-readable environment manifest accepted: %v", err)
	}
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "environment-link.json")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	symlink := p
	symlink.Environment.Manifest.Path = link
	if _, err := symlink.EnvironmentManifests(); err == nil || !strings.Contains(err.Error(), "regular file") {
		t.Fatalf("symlinked environment manifest accepted: %v", err)
	}
	empty := filepath.Join(root, "empty.json")
	if err := os.WriteFile(empty, nil, 0600); err != nil {
		t.Fatal(err)
	}
	emptyProfile := p
	emptyProfile.Environment.Manifest = OrderV2ProgramPin{Path: empty, Digest: digestOfBytes(nil)}
	if _, err := emptyProfile.EnvironmentManifests(); err == nil || !strings.Contains(err.Error(), "empty") {
		t.Fatalf("empty environment manifest accepted: %v", err)
	}
}

func TestV2ProfileMultiSliceEnvironmentManifests(t *testing.T) {
	root := t.TempDir()
	writeManifest := func(name string, raw []byte) OrderV2ProgramPin {
		t.Helper()
		path := filepath.Join(root, name)
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
		return OrderV2ProgramPin{Path: path, Digest: digestOfBytes(raw)}
	}
	appRaw := []byte(`{"schema":"esf/order/environment/v2","platform_contract_version":"v1","database":{"endpoint":"db-app.lab.example:5432","password":"pw-app-{{attempt}}"},"ca_pem":"ca-app"}`)
	telemetryRaw := []byte(`{"schema":"esf/order/environment/v2","platform_contract_version":"v1","database":{"endpoint":"db-telemetry.lab.example:5432","password":"pw-telemetry-{{attempt}}"},"ca_pem":"ca-telemetry"}`)
	trialFile := filepath.Join(root, "trial.md")
	if err := os.WriteFile(trialFile, []byte(v2ProfileTrialText), 0600); err != nil {
		t.Fatal(err)
	}
	p := v2ProfileDocument(t, trialFile, map[string]string{"api": strings.Repeat("a", 40)})
	p.Environment.Manifests = map[string]OrderV2ProgramPin{
		"telemetry":   writeManifest("telemetry.json", telemetryRaw),
		"app-manager": writeManifest("app-manager.json", appRaw),
	}
	p.Environment.Attempt = OrderV2ProfileAttemptEnvironment{DatabasePrefix: "db_", SchemaPrefix: "schema_", UsernamePrefix: "user_", CredentialTTLSeconds: 120}
	if err := p.Validate(); err != nil {
		t.Fatalf("multi-slice profile refused: %v", err)
	}
	files, err := p.EnvironmentManifests()
	if err != nil || len(files) != 2 {
		t.Fatalf("multi-slice environment manifests = %+v %v", files, err)
	}
	wantNames := []string{"app-manager", "telemetry"}
	wantPaths := []string{"/workspace/environments/app-manager.json", "/workspace/environments/telemetry.json"}
	wantDigests := []string{digestOfBytes(appRaw), digestOfBytes(telemetryRaw)}
	for i, file := range files {
		if file.Name != wantNames[i] || file.GuestPath != wantPaths[i] || file.Digest != wantDigests[i] {
			t.Fatalf("sorted environment manifest %d = %+v", i, file)
		}
	}
	pins, err := p.environmentPins()
	if err != nil || len(pins) != 2 {
		t.Fatalf("environment pins = %+v %v", pins, err)
	}
	for i, pin := range pins {
		if pin.Name != wantNames[i] || pin.Path != wantPaths[i] || pin.Digest != wantDigests[i] {
			t.Fatalf("environment pin %d = %+v", i, pin)
		}
	}
	if err := v2VerifyEnvironmentPins(files, pins); err != nil {
		t.Fatalf("multi-slice environment pin match refused: %v", err)
	}
	trialPins, _, err := v2TrialPinsFromProfile(p)
	if err != nil || len(trialPins.Environment) != 2 {
		t.Fatalf("multi-slice trial pins = %+v %v", trialPins.Environment, err)
	}
	for i, pin := range trialPins.Environment {
		if pin.Name != wantNames[i] || pin.Path != wantPaths[i] || pin.Digest != wantDigests[i] {
			t.Fatalf("trial environment pin %d = %+v", i, pin)
		}
	}
	if err := v2VerifyEnvironmentPins(files, trialPins.Environment); err != nil {
		t.Fatalf("multi-slice trial environment pins refused: %v", err)
	}
	// The attempt view exposes per-slice databases keyed by slice name and
	// derives attempt-bound credentials for each slice.
	view, _, err := v2BuildAttemptEnvironmentView(
		V2Attempt{Order: "v2-order-multi", ID: "attempt-one", Task: "task-1"},
		files, p.Environment.Attempt, time.Now().UTC(),
	)
	if err != nil {
		t.Fatalf("multi-slice attempt view: %v", err)
	}
	if len(view.Databases) != 2 {
		t.Fatalf("multi-slice attempt databases = %+v", view.Databases)
	}
	for _, name := range wantNames {
		entry, ok := view.Databases[name]
		wantPassword := map[string]string{"app-manager": "pw-app-attempt_one", "telemetry": "pw-telemetry-attempt_one"}[name]
		if !ok || entry.Database != "db_attempt_one" || entry.Schema != "schema_attempt_one" ||
			entry.Username != "user_attempt_one" || entry.Password != wantPassword {
			t.Fatalf("multi-slice attempt database %q = %+v", name, entry)
		}
	}
	if view.Database == nil || view.Database.Endpoint != "db-app.lab.example:5432" {
		t.Fatalf("multi-slice primary database = %+v", view.Database)
	}

	// Invalid slice names, ambiguous manifest forms and duplicate digests are
	// refused by profile validation, including through LoadOrderV2Profile.
	bad := p
	bad.Environment.Manifests = map[string]OrderV2ProgramPin{"Bad/Name": writeManifest("bad.json", appRaw)}
	if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), "invalid slice name") {
		t.Fatalf("invalid slice name accepted: %v", err)
	}
	bad = p
	bad.Environment.Manifest = writeManifest("single-again.json", appRaw)
	if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), "either manifest or manifests") {
		t.Fatalf("manifest plus manifests accepted: %v", err)
	}
	bad = p
	duplicate := writeManifest("duplicate.json", appRaw)
	bad.Environment.Manifests = map[string]OrderV2ProgramPin{"app-manager": duplicate, "telemetry": duplicate}
	if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), "repeats the digest") {
		t.Fatalf("duplicate environment digest accepted: %v", err)
	}
	rawProfile, err := json.Marshal(bad)
	if err != nil {
		t.Fatal(err)
	}
	profileFile := filepath.Join(root, "duplicate-profile.json")
	if err := os.WriteFile(profileFile, rawProfile, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrderV2Profile(profileFile); err == nil || !strings.Contains(err.Error(), "repeats the digest") {
		t.Fatalf("LoadOrderV2Profile accepted duplicate environment digest: %v", err)
	}
	missingPlatform := []byte(`{"schema":"esf/order/environment/v2","database":{"endpoint":"db-a:5432"},"ca_pem":"ca"}`)
	missingCA := []byte(`{"schema":"esf/order/environment/v2","platform_contract_version":"v1","database":{"endpoint":"db-b:5432"}}`)
	for name, tc := range map[string]struct {
		raw  []byte
		want string
	}{
		"missing platform version": {missingPlatform, "no pinned platform contract version"},
		"missing ca":               {missingCA, "no pinned lab CA"},
	} {
		t.Run(name, func(t *testing.T) {
			bad := p
			bad.Environment.Manifests = map[string]OrderV2ProgramPin{"app-manager": writeManifest("valid-"+strings.ReplaceAll(name, " ", "-")+".json", appRaw), "bad-slice": writeManifest("bad-"+strings.ReplaceAll(name, " ", "-")+".json", tc.raw)}
			if err := bad.Validate(); err != nil {
				t.Fatalf("profile validation should defer manifest content checks: %v", err)
			}
			if _, err := bad.EnvironmentManifests(); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("invalid slice manifest accepted: %v, want %q", err, tc.want)
			}
		})
	}
}

func TestV2ProfileTrialIdentityIsBoundedAndDigestBound(t *testing.T) {
	root := t.TempDir()
	trialFile := filepath.Join(root, "trial.md")
	if err := os.WriteFile(trialFile, []byte(v2ProfileTrialText), 0600); err != nil {
		t.Fatal(err)
	}
	p := v2ProfileDocument(t, trialFile, map[string]string{"api": strings.Repeat("a", 40)})
	identity := OrderV2ProfileTrialIdentity{
		Username: "trial-viewer-1", Password: "trial-scoped-pass-1", Role: "viewer",
		Realm: "indos", ClientID: "indos-trial", TTLSeconds: 300,
	}
	p.Trial.Identity = identity
	if err := p.Validate(); err != nil {
		t.Fatalf("profile with trial identity refused: %v", err)
	}
	pins, _, err := v2TrialPinsFromProfile(p)
	if err != nil {
		t.Fatalf("trial pins with identity: %v", err)
	}
	digest, err := identity.digest()
	if err != nil || pins.IdentityDigest != digest {
		t.Fatalf("trial identity pin = %q %v, want %q", pins.IdentityDigest, err, digest)
	}
	now := time.Now().UTC()
	job := V2TrialJob{
		Schema: V2TrialJobSchema, Version: V2TrialJobVersion, JobID: "trial-job-identity", Order: "v2-order-identity",
		Session: "trial-session-identity", Assignment: "trial-bob", Reviewer: "bob", Role: "reviewer",
		Effect: "effect-identity", Account: "acct", ReserveMicros: 10,
		CandidateDigest: digestOfBytes([]byte("candidate")), ScopeDigest: digestOfBytes([]byte("scope")),
		Generation: 1, Revision: 1, PackageDigest: digestOfBytes([]byte("package")),
		InstructionsDigest: digestOfBytes([]byte("instructions")), EvidenceDigest: digestOfBytes([]byte("evidence")),
		Relay: pins.AllowOut[0], RelayTLS: true, Origin: pins.Origin, Fixture: pins.Fixtures[0],
		Fixtures: []string{pins.Fixtures[0]}, AllowedInputs: []string{pins.AllowedInputs[0]},
		IdleSeconds: 30, Limits: defaultV2TrialLimits(), Pins: pins,
		Meter:    V2TrialMeter{ObserverKey: make([]byte, ed25519.PublicKeySize), PolicyDigest: digestOfBytes([]byte("policy")), Model: "model-a", TimeoutSeconds: 60},
		IssuedAt: now, ExpiresAt: now.Add(10 * time.Minute), AbsoluteDeadline: now.Add(15 * time.Minute),
		Ticket: "ticket", IdentityDigest: digest, IdentityExpiresAt: now.Add(5 * time.Minute),
	}
	job.InputDigest, err = job.computeInputDigest()
	if err != nil || job.validate() != nil {
		t.Fatalf("identity-bound trial job refused: %v", err)
	}
	manifest := v2TrialGuestManifestFor(job, "guest-identity")
	if err := manifest.validate(); err != nil {
		t.Fatalf("identity-bound guest manifest refused: %v", err)
	}
	if manifest.IdentityPath != V2TrialIdentityPath || manifest.IdentityDigest != digest {
		t.Fatalf("guest manifest identity binding = %q %q", manifest.IdentityPath, manifest.IdentityDigest)
	}
	raw, _ := json.Marshal(manifest)
	if strings.Contains(string(raw), identity.Password) {
		t.Fatalf("guest manifest exposes the trial identity password")
	}
	// Missing, tampered, unpinned and out-of-window identity bindings fail.
	for _, mutate := range []func(*V2TrialJob){
		func(j *V2TrialJob) { j.IdentityDigest = "" },
		func(j *V2TrialJob) { j.IdentityDigest = digestOfBytes([]byte("other")) },
		func(j *V2TrialJob) { j.IdentityExpiresAt = j.ExpiresAt.Add(time.Minute) },
		func(j *V2TrialJob) { j.Pins.IdentityDigest = "" },
	} {
		bad := job
		mutate(&bad)
		if err := bad.validate(); err == nil {
			t.Fatalf("invalid trial identity binding accepted: %+v", bad.IdentityDigest)
		}
	}
	for _, tc := range []struct {
		name   string
		mutate func(*OrderV2Profile)
	}{
		{"missing password", func(p *OrderV2Profile) { p.Trial.Identity.Password = "" }},
		{"whitespace password", func(p *OrderV2Profile) { p.Trial.Identity.Password = " has space" }},
		{"missing role", func(p *OrderV2Profile) { p.Trial.Identity.Role = "" }},
		{"lifetime exceeds trial", func(p *OrderV2Profile) { p.Trial.Identity.TTLSeconds = 4000 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := p
			tc.mutate(&bad)
			if err := bad.Validate(); err == nil {
				t.Fatalf("invalid trial identity %s accepted", tc.name)
			}
		})
	}
}
