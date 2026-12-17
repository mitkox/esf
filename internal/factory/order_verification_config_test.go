package factory

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/mitkox/esf/internal/evidence"
)

type v2VerifyConfigFixture struct {
	t           *testing.T
	root        string
	profile     OrderV2Profile
	profileFile string
	trialFile   string
	inputDir    string
	outputDir   string
	socketDir   string
	configFile  string
	role        OrderV2VerificationConfig
	cfg         Config
}

func newV2VerifyConfigFixture(t *testing.T) *v2VerifyConfigFixture {
	t.Helper()
	root, err := filepath.EvalSymlinks(v2TestDir(t))
	if err != nil {
		t.Fatal(err)
	}
	trialFile := filepath.Join(root, "trial.md")
	if err = os.WriteFile(trialFile, []byte(v2ProfileTrialText), 0600); err != nil {
		t.Fatal(err)
	}
	profile := v2ProfileDocument(t, trialFile, map[string]string{"api": strings.Repeat("a", 40)})
	profileFile := filepath.Join(root, "profile.json")
	raw, err := json.Marshal(profile)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(profileFile, raw, 0600); err != nil {
		t.Fatal(err)
	}
	inputDir := filepath.Join(root, "input")
	outputDir := filepath.Join(root, "output")
	socketDir := filepath.Join(root, "run")
	for _, dir := range []string{inputDir, outputDir, socketDir} {
		if err = os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	role := OrderV2VerificationConfig{
		Schema: OrderV2VerificationConfigSchema, Version: OrderV2VerificationConfigVersion,
		Project: "proj", Queue: "orders-v2-verification",
		Template: profile.Trial.Template, TimeoutSeconds: profile.Trial.TimeoutSeconds,
		AllowOut:        append([]string(nil), profile.Trial.AllowOut...),
		ObserverSocket:  filepath.Join(socketDir, "observer.sock"),
		AdmissionSocket: filepath.Join(socketDir, "admission.sock"),
		ProfileFile:     profileFile, InputDir: inputDir, OutputDir: outputDir,
		Cube: OrderV2VerificationCube{APIURL: "http://127.0.0.1:4000"},
	}
	configFile := filepath.Join(root, "verification.json")
	writeV2VerifyRole(t, configFile, role)
	cfg := Config{Orders: OrderConfig{
		V2Mode: V2Protected, V2Queue: "orders-v2",
		V2ExecutionQueue: "orders-v2-execution", V2VerificationQueue: "orders-v2-verification",
		V2VerificationConfigFile: configFile, V2ProfileFile: profileFile,
		V2VerificationInputDir: inputDir, V2VerificationOutputDir: outputDir,
	}}
	return &v2VerifyConfigFixture{
		t: t, root: root, profile: profile, profileFile: profileFile, trialFile: trialFile,
		inputDir: inputDir, outputDir: outputDir, socketDir: socketDir,
		configFile: configFile, role: role, cfg: cfg,
	}
}

func writeV2VerifyRole(t *testing.T, file string, role OrderV2VerificationConfig) {
	t.Helper()
	raw, err := json.Marshal(role)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(file, raw, 0600); err != nil {
		t.Fatal(err)
	}
}

func (f *v2VerifyConfigFixture) writeProfile(profile OrderV2Profile) {
	f.t.Helper()
	raw, err := json.Marshal(profile)
	if err != nil {
		f.t.Fatal(err)
	}
	if err = os.WriteFile(f.profileFile, raw, 0600); err != nil {
		f.t.Fatal(err)
	}
}

func TestV2VerificationRoleConfigValidAndJournalFree(t *testing.T) {
	f := newV2VerifyConfigFixture(t)
	role, err := LoadOrderV2VerificationConfig(f.configFile)
	if err != nil {
		t.Fatalf("valid role config rejected: %v", err)
	}
	loaded, profile, err := f.cfg.LoadV2VerificationRole()
	if err != nil || loaded.Queue != "orders-v2-verification" || profile.Project != "proj" {
		t.Fatalf("LoadV2VerificationRole = %+v %+v %v", loaded, profile, err)
	}
	if err = f.cfg.ValidateV2Worker(V2RoleVerification); err != nil {
		t.Fatalf("ValidateV2Worker(verification) = %v", err)
	}
	acts, err := NewV2VerificationActivities(f.cfg)
	if err != nil {
		t.Fatalf("NewV2VerificationActivities = %v", err)
	}
	// The activity surface holds no V2Desk, journal key or journal-writing
	// method, and registers only the verification activities.
	typ := reflect.TypeOf(acts).Elem()
	for i := 0; i < typ.NumField(); i++ {
		if typ.Field(i).Type == reflect.TypeOf((*V2Desk)(nil)) {
			t.Fatalf("verification activities carry a writer desk field %q", typ.Field(i).Name)
		}
	}
	for i := 0; i < reflect.TypeOf(acts).NumMethod(); i++ {
		name := reflect.TypeOf(acts).Method(i).Name
		for _, forbidden := range []string{"Update", "Settle", "Reserve", "V2RecordCandidate", "PublishCandidate"} {
			if strings.Contains(name, forbidden) {
				t.Fatalf("verification activities expose journal method %q", name)
			}
		}
	}
	rec := &v2RecordingRegistrar{}
	acts.registerWorker(rec)
	if len(rec.workflows) != 0 || !reflect.DeepEqual(rec.activities, []string{"V2VerificationQualify", "V2VerificationTrial"}) {
		t.Fatalf("verification registration = %v %v", rec.workflows, rec.activities)
	}
	_ = role
}

func TestV2VerificationRoleConfigRefusalMatrix(t *testing.T) {
	f := newV2VerifyConfigFixture(t)
	// Shared config refuses every authority the verification role must not
	// carry, before any Temporal poller or journal desk exists.
	mainMutations := []struct {
		name   string
		mutate func(*Config)
		want   string
	}{
		{"policy file", func(c *Config) { c.Orders.PolicyFile = "/etc/esf/policy.json" }, "policy authority"},
		{"key file", func(c *Config) { c.Orders.KeyFile = "/etc/esf/key" }, "credentials"},
		{"permission token", func(c *Config) { c.Orders.PermissionTokenFile = "/etc/esf/token" }, "credentials"},
		{"public key", func(c *Config) { c.Orders.PublicKey = "/etc/esf/pub" }, "credentials"},
		{"journal root", func(c *Config) { c.Orders.Root = f.root }, "journal roots"},
		{"audit root", func(c *Config) { c.Orders.AuditRoot = f.root }, "journal roots"},
		{"enrolled repository", func(c *Config) { c.Orders.Repositories = []string{"local:/tmp"} }, "journal roots"},
		{"gateway socket", func(c *Config) { c.Orders.V2CommandSocket = "/tmp/x.sock" }, "gateway"},
		{"admission server socket", func(c *Config) { c.Orders.V2AdmissionSocket = "/tmp/a.sock" }, "gateway"},
		{"v1 order mode", func(c *Config) { c.Orders.Mode = V2Protected }, "V1 order authority"},
		{"v1 queue", func(c *Config) { c.Orders.Queue = "orders" }, "V1 order worker queue"},
		{"harness registry", func(c *Config) { c.Harnesses = map[string]HarnessConfig{"a": {}} }, "model or harness"},
		{"model registry", func(c *Config) { c.Models = map[string]ModelConfig{"a": {}} }, "model or harness"},
		{"forge delivery", func(c *Config) { c.ForgeConnector.Enabled = true }, "forge or delivery"},
		{"lifecycle authority", func(c *Config) { c.Lifecycle.Enabled = true }, "lifecycle"},
		{"evidence authority", func(c *Config) { c.Evidence.Enabled = true }, "lifecycle or evidence"},
		{"identity credential", func(c *Config) { c.Identity.Enabled = true }, "identity"},
		{"teams gateway", func(c *Config) { c.Chat.Teams.Enabled = true }, "gateway"},
		{"deploy authority", func(c *Config) { c.Deploy = map[string]DeployTargetConfig{"prod": {Enabled: true}} }, "deploy"},
		{"intake authority", func(c *Config) { c.Intake.Enabled = true }, "intake"},
	}
	for _, tc := range mainMutations {
		t.Run("shared/"+tc.name, func(t *testing.T) {
			cfg := f.cfg
			tc.mutate(&cfg)
			if err := cfg.ValidateV2Worker(V2RoleVerification); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("ValidateV2Worker(verification) = %v, want %q", err, tc.want)
			}
		})
	}
	t.Run("missing role config file field", func(t *testing.T) {
		cfg := f.cfg
		cfg.Orders.V2VerificationConfigFile = ""
		if _, _, err := cfg.LoadV2VerificationRole(); err == nil || !strings.Contains(err.Error(), "v2_verification_config_file") {
			t.Fatalf("missing role config = %v", err)
		}
	})
	t.Run("missing profile", func(t *testing.T) {
		cfg := f.cfg
		cfg.Orders.V2ProfileFile = ""
		role := f.role
		role.ProfileFile = ""
		writeV2VerifyRole(t, f.configFile, role)
		defer writeV2VerifyRole(t, f.configFile, f.role)
		if _, _, err := cfg.LoadV2VerificationRole(); err == nil || !strings.Contains(err.Error(), "profile") {
			t.Fatalf("missing profile = %v", err)
		}
	})
	t.Run("mismatched profile paths", func(t *testing.T) {
		cfg := f.cfg
		cfg.Orders.V2ProfileFile = filepath.Join(f.root, "other.json")
		if _, _, err := cfg.LoadV2VerificationRole(); err == nil || !strings.Contains(err.Error(), "profile path differs") {
			t.Fatalf("mismatched profile paths = %v", err)
		}
	})
	t.Run("unknown credential field in role file", func(t *testing.T) {
		raw, err := os.ReadFile(f.configFile)
		if err != nil {
			t.Fatal(err)
		}
		var doc map[string]any
		if err = json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		doc["journal_signing_key_file"] = "/etc/esf/key"
		bad, _ := json.Marshal(doc)
		badFile := filepath.Join(f.root, "bad-unknown.json")
		if err = os.WriteFile(badFile, bad, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err = LoadOrderV2VerificationConfig(badFile); err == nil || !strings.Contains(err.Error(), "unknown field") {
			t.Fatalf("unknown credential field = %v", err)
		}
	})
	t.Run("role config not owner only", func(t *testing.T) {
		badFile := filepath.Join(f.root, "bad-mode.json")
		writeV2VerifyRole(t, badFile, f.role)
		if err := os.Chmod(badFile, 0644); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadOrderV2VerificationConfig(badFile); err == nil {
			t.Fatal("world-readable role config accepted")
		}
	})
	roleCases := []struct {
		name   string
		mutate func(*OrderV2VerificationConfig)
		want   string
	}{
		{"wrong schema", func(c *OrderV2VerificationConfig) { c.Schema = "wrong" }, "schema"},
		{"wrong version", func(c *OrderV2VerificationConfig) { c.Version = 2 }, "version"},
		{"missing queue", func(c *OrderV2VerificationConfig) { c.Queue = "" }, "queue"},
		{"wrong project", func(c *OrderV2VerificationConfig) { c.Project = "other" }, "project"},
		{"template differs from profile", func(c *OrderV2VerificationConfig) { c.Template = "other-template" }, "template"},
		{"timeout differs from profile", func(c *OrderV2VerificationConfig) { c.TimeoutSeconds = 61 }, "template contract"},
		{"allowlist differs from profile", func(c *OrderV2VerificationConfig) { c.AllowOut = []string{"other.test:443"} }, "allowlist"},
		{"cube template mismatch", func(c *OrderV2VerificationConfig) { c.Cube.TemplateID = "other-template" }, "template_id differs"},
		{"missing cube api", func(c *OrderV2VerificationConfig) { c.Cube.APIURL = "" }, "api_url"},
		{"input output overlap", func(c *OrderV2VerificationConfig) { c.OutputDir = filepath.Join(f.inputDir, "out") }, ""},
		{"same sockets", func(c *OrderV2VerificationConfig) { c.AdmissionSocket = c.ObserverSocket }, "sockets must differ"},
		{"relative input", func(c *OrderV2VerificationConfig) { c.InputDir = "input" }, "input_dir"},
		{"owner writable output missing", func(c *OrderV2VerificationConfig) { c.OutputDir = filepath.Join(f.root, "missing") }, "output_dir"},
	}
	for _, tc := range roleCases {
		t.Run("role/"+tc.name, func(t *testing.T) {
			role := f.role
			role.AllowOut = append([]string(nil), f.role.AllowOut...)
			tc.mutate(&role)
			err := role.Validate()
			if err != nil {
				return
			}
			// Role-only validation passed; cross-check profile/queue must
			// still refuse the mismatch.
			loadedProfile, loadErr := LoadOrderV2Profile(f.profileFile)
			if loadErr != nil {
				t.Fatal(loadErr)
			}
			cross := validateV2VerificationConfigProfile(role, loadedProfile, QueueCheck{queue: "orders-v2-verification", project: "proj"})
			if cross == nil {
				t.Fatalf("role mutation %q was accepted by both validators", tc.name)
			}
			if tc.want != "" && !strings.Contains(cross.Error(), tc.want) {
				t.Fatalf("cross-check error = %v, want %q", cross, tc.want)
			}
		})
	}
	t.Run("queue mismatch", func(t *testing.T) {
		cfg := f.cfg
		cfg.Orders.V2VerificationQueue = "other-v2-verification"
		if _, _, err := cfg.LoadV2VerificationRole(); err == nil || !strings.Contains(err.Error(), "queue") {
			t.Fatalf("queue mismatch = %v", err)
		}
	})
	t.Run("expected queue env", func(t *testing.T) {
		t.Setenv("ESF_EXPECT_V2_VERIFICATION_QUEUE", "other-v2-verification")
		if _, _, err := f.cfg.LoadV2VerificationRole(); err == nil || !strings.Contains(err.Error(), "unexpected V2 verification queue") {
			t.Fatalf("expected queue env = %v", err)
		}
	})
	t.Run("expected project env", func(t *testing.T) {
		t.Setenv("ESF_EXPECT_ORDER_PROJECT", "other")
		if _, _, err := f.cfg.LoadV2VerificationRole(); err == nil || !strings.Contains(err.Error(), "unexpected order project") {
			t.Fatalf("expected project env = %v", err)
		}
	})
	t.Run("group writable input mount", func(t *testing.T) {
		dir := filepath.Join(f.root, "group-input")
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, 0770); err != nil {
			t.Fatal(err)
		}
		role := f.role
		role.InputDir = dir
		if err := role.Validate(); err == nil {
			t.Fatal("group-writable input mount accepted")
		}
	})
	t.Run("profile missing pin", func(t *testing.T) {
		profile := f.profile
		profile.Programs.Builder = OrderV2ProgramPin{}
		f.writeProfile(profile)
		defer f.writeProfile(f.profile)
		if _, _, err := f.cfg.LoadV2VerificationRole(); err == nil || !strings.Contains(err.Error(), "builder") {
			t.Fatalf("missing builder pin = %v", err)
		}
	})
	t.Run("profile missing trial contract", func(t *testing.T) {
		profile := f.profile
		profile.Trial.Instructions.Digest = ""
		f.writeProfile(profile)
		defer f.writeProfile(f.profile)
		if _, _, err := f.cfg.LoadV2VerificationRole(); err == nil || !strings.Contains(err.Error(), "trial") {
			t.Fatalf("missing trial contract = %v", err)
		}
	})
	_ = evidence.MaxAttachmentBytes
}

func TestV2VerificationAllowlistCrossChecksQualificationSplit(t *testing.T) {
	f := newV2VerifyConfigFixture(t)
	profile := v2SplitEgressProfile(t)
	profile.Trial.Instructions = f.profile.Trial.Instructions
	profile.Programs = f.profile.Programs
	profile.Trial.Immutable = f.profile.Trial.Immutable
	profile.People = f.profile.People
	profile.Roles = f.profile.Roles
	profile.CapabilityOwner = f.profile.CapabilityOwner
	profile.Repositories = f.profile.Repositories
	profile.CheckFamilies = f.profile.CheckFamilies
	profile.Interfaces = f.profile.Interfaces
	profile.Limits = f.profile.Limits
	profile.Budget = f.profile.Budget
	profile.Risk = f.profile.Risk
	profile.Trial.Assignments = f.profile.Trial.Assignments
	profile.Trial.Fixtures = f.profile.Trial.Fixtures
	profile.Trial.AllowedInputs = f.profile.Trial.AllowedInputs
	profile.Trial.Origin = f.profile.Trial.Origin
	profile.Trial.Template = f.profile.Trial.Template
	profile.Trial.TimeoutSeconds = f.profile.Trial.TimeoutSeconds
	profile.Trial.Verification = f.profile.Trial.Verification
	f.writeProfile(profile)
	defer f.writeProfile(f.profile)

	role := f.role
	role.AllowOut = append([]string(nil), profile.Trial.AllowOutQualification...)
	writeV2VerifyRole(t, f.configFile, role)
	defer writeV2VerifyRole(t, f.configFile, f.role)
	if _, _, err := f.cfg.LoadV2VerificationRole(); err != nil {
		t.Fatalf("verification role with qualification allowlist refused: %v", err)
	}

	// Once the split is configured the role must cross-check against the
	// qualification/capture allowlist, not the trial list.
	role.AllowOut = append([]string(nil), profile.Trial.AllowOut...)
	writeV2VerifyRole(t, f.configFile, role)
	if _, _, err := f.cfg.LoadV2VerificationRole(); err == nil || !strings.Contains(err.Error(), "qualification allowlist") {
		t.Fatalf("verification role with trial allowlist = %v, want qualification allowlist refusal", err)
	}
	// Malformed and wildcard role allowlists fail closed too.
	for _, bad := range [][]string{{"*:443"}, {"https://proxy.lab.example"}, {"proxy.lab.example:0"}} {
		role.AllowOut = bad
		writeV2VerifyRole(t, f.configFile, role)
		if _, _, err := f.cfg.LoadV2VerificationRole(); err == nil {
			t.Fatalf("verification role allowlist %v accepted", bad)
		}
	}
}

func TestV2VerificationWorkerStartsOnVerificationQueue(t *testing.T) {
	f := newV2VerifyConfigFixture(t)
	service, cancel, done := startV2WorkerRole(t, f.cfg, V2RoleVerification)
	seen := waitV2WorkerPolls(t, service, done, "workflow/orders-v2-verification", "activity/orders-v2-verification")
	service.checkStopped(t, cancel, done)
	for len(service.polls) > 0 {
		seen = append(seen, <-service.polls)
	}
	for _, poll := range seen {
		for _, other := range []string{"orders-v2", "orders-v2-execution"} {
			if strings.HasSuffix(poll, "/"+other) {
				t.Fatalf("verification worker polled coordinator/execution queue %s", poll)
			}
		}
	}
}
