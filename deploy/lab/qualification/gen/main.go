// Command gen writes the local ESF V2 lab policy, profile, role configs and
// host-service configs from the compiled pinned lab programs. It is local lab
// tooling only; it never changes production code and uses the production
// struct encoders so JSON field names match the workers exactly.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/mitkox/esf/internal/chat"
	"github.com/mitkox/esf/internal/evidence"
	"github.com/mitkox/esf/internal/factory"
	"github.com/mitkox/esf/internal/forge"
	"github.com/mitkox/esf/internal/spec"
	"github.com/mitkox/esf/internal/tomlx"
)

var labFixture = []byte("ESF V2 lab replay fixture v1\n")

func digestBytes(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func digestOf(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return digestBytes(b)
}

func mustRead(path string) []byte {
	raw, err := os.ReadFile(path)
	if err != nil {
		panic(err)
	}
	return raw
}

func mustWrite(path string, data []byte, mode os.FileMode) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		panic(err)
	}
	if err := os.WriteFile(path, data, mode); err != nil {
		panic(err)
	}
}

func mustJSON(path string, v any, mode os.FileMode) {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		panic(err)
	}
	raw = append(raw, '\n')
	mustWrite(path, raw, mode)
}

func progPin(binDir, name string) factory.OrderV2ProgramPin {
	data := mustRead(filepath.Join(binDir, name))
	return factory.OrderV2ProgramPin{Path: "/opt/esf/qualification/" + name, Digest: digestBytes(data)}
}

func main() {
	binDir := flag.String("bin", "deploy/lab/qualification/programs/bin", "compiled program binary directory")
	out := flag.String("out", "", "output directory")
	templateID := flag.String("template", "", "approved Cube template id")
	repoBase := flag.String("base", "", "pinned api repository base commit")
	keysDir := flag.String("keys", "", "generated keys directory")
	tlsDir := flag.String("tls", "", "generated TLS directory")
	flag.Parse()
	for name, value := range map[string]string{"out": *out, "template": *templateID, "base": *repoBase, "keys": *keysDir, "tls": *tlsDir} {
		if strings.TrimSpace(value) == "" {
			panic("missing -" + name)
		}
	}
	if err := run(*binDir, *out, *templateID, *repoBase, *keysDir, *tlsDir); err != nil {
		fmt.Fprintln(os.Stderr, "config gen:", err)
		os.Exit(1)
	}
}

func run(binDir, out, templateID, repoBase, keysDir, tlsDir string) error {
	programs := factory.OrderV2ProfilePrograms{
		Planning: progPin(binDir, "planning"), Feedback: progPin(binDir, "feedback"),
		Builder: progPin(binDir, "builder"), Installer: progPin(binDir, "installer"),
		Verifier: progPin(binDir, "verifier"), Observer: progPin(binDir, "observer"),
		Sanitizer: progPin(binDir, "sanitizer"), TrialClient: progPin(binDir, "trial_client"),
		TrialBrowser: progPin(binDir, "trial_browser"),
	}
	agentPin := progPin(binDir, "agent")
	agentPub := mustRead(filepath.Join(keysDir, "intake.pub.raw"))
	_ = agentPub

	readPub := mustRead(filepath.Join(keysDir, "read.pub.raw"))
	intakePub := mustRead(filepath.Join(keysDir, "intake.pub.raw"))
	decisionPub := mustRead(filepath.Join(keysDir, "decision.pub.raw"))
	proofPub := mustRead(filepath.Join(keysDir, "proof.pub.raw"))
	observerPub := mustRead(filepath.Join(keysDir, "observer.pub.raw"))
	journalPub := mustRead(filepath.Join(keysDir, "journal.pub.raw"))
	_ = journalPub
	agentDigest := digestBytes(mustRead(filepath.Join(binDir, "agent")))
	harnessCfg := factory.Config{Harnesses: map[string]factory.HarnessConfig{
		"lab-agent": {
			Type: "generic", Executable: "/opt/esf/qualification/agent",
			Args: []string{"run", "{{model}}"}, Model: "lab-model",
			PromptMode: "stdin_file", Timeout: tomlx.Duration(60 * time.Second),
		},
	}}
	harnessDigest, err := harnessCfg.OrderHarnessDigest("lab-agent")
	if err != nil {
		return fmt.Errorf("harness digest: %w", err)
	}
	trialText := mustRead(filepath.Join(filepath.Dir(binDir), "trial.md"))
	mustWrite(filepath.Join(out, "trial.md"), trialText, 0o644)
	candidatePin := progPin(binDir, "candidate_server")

	repoSource := "local:/var/lib/esf/sources/api"
	prof := factory.OrderV2Profile{
		Schema: factory.OrderV2ProfileSchema, Version: factory.OrderV2ProfileVersion, Project: "power",
		Repositories: map[string]factory.OrderV2ProfileRepository{
			"api": {Base: repoBase, Read: []string{"src", "docs"}, Write: []string{"src"}},
		},
		Interfaces: map[string]string{"site-data": "v1"},
		CheckFamilies: map[string]factory.OrderV2ProfileCheckFamily{
			"replay": {Description: "the installed candidate serves the north reading", Measure: "site value served by candidate", Mandatory: true},
			"visible-page": {
				Description: "the candidate page shows the north reading", Measure: "visible selected site",
				Mandatory: false, Visible: true,
			},
			"reviewer-review": {
				Description: "the reviewer confirms the candidate and trial evidence",
				Measure:     "reviewer judgment", Mandatory: false, Manual: true, ManualRole: "reviewer",
				Rubric: "Confirm the candidate behavior and the reviewer trial display and export match the approved scope.",
			},
			"operator-review": {
				Description: "the operator confirms the accepted candidate evidence",
				Measure:     "operator judgment", Mandatory: false, Manual: true, ManualRole: "operator",
				Rubric: "Confirm the sealed candidate, trial receipt and machine evidence support accepting the package.",
			},
		},
		People: map[string]factory.OrderV2ProfilePerson{
			"alice":   {Roles: []string{"requester", "implementer"}},
			"bob":     {Roles: []string{"implementer", "reviewer"}},
			"carol":   {Roles: []string{"operator", "reviewer"}},
			"dave":    {Roles: []string{"reviewer"}},
			"sponsor": {Roles: []string{"sponsor"}},
		},
		Roles: map[string]int{"operator": 1, "reviewer": 1}, CapabilityOwner: "carol",
		Limits: factory.OrderV2ProfileLimits{
			Parallel: 2, MaxTasks: 4, MaxAttempts: 8, Repairs: 1, LifetimeSeconds: 3600,
			AttemptMicros: 500, VerificationMicros: 300, TrialMicros: 200, MaxCostMicros: 2500,
			AttachmentBytes: 16 << 20, AttachmentFiles: 64, PlanningMicros: 300,
		},
		Budget: factory.OrderV2ProfileBudget{
			PlanningMicros: 300, AttemptMicros: 500, VerificationMicros: 600,
			RepairMicros: 500, TrialMicros: 200, TotalMicros: 2100,
		},
		Risk:     factory.OrderV2ProfileRisk{Tiers: []string{"low", "human-approval", "high"}, Max: "human-approval"},
		Programs: programs,
		Trial: factory.OrderV2ProfileTrial{
			Instructions: factory.OrderV2ProgramPin{Path: "/etc/esf/v2/trial.md", Digest: digestBytes(trialText)},
			Template:     templateID, TimeoutSeconds: 300, AllowOut: []string{"192.168.0.16:80", "192.168.0.16:7443"},
			Immutable: []factory.OrderV2ProgramPin{
				programs.Builder, programs.Installer, programs.Verifier, programs.Observer,
				programs.Sanitizer, programs.TrialClient, programs.TrialBrowser,
				programs.Planning, programs.Feedback, agentPin, candidatePin,
			},
			Origin: "https://trial.lab.example", IdleSeconds: 60, MaxMinutes: 10,
			AllowedInputs: []string{digestBytes([]byte("esf-v2-lab-approved-trial-input-v1"))},
			Fixtures:      []string{"fixture-page"},
			Assignments:   []evidence.OrderV2TrialAssignment{{ID: "trial-bob", Reviewer: "bob", Role: "reviewer"}},
			Verification: factory.OrderV2ProfileTrialVerification{
				VerifyDigests: true, RequireCleanup: true, RequireSignedUsage: true, MaxSessions: 1,
			},
		},
	}
	mustJSON(filepath.Join(out, "profile.json"), prof, 0o600)

	fixtureDigest := digestBytes(labFixture)
	verifierDigest := programs.Verifier.Digest
	checkReplay := spec.Check{
		PublicExpected: "north", Expected: "north", Unit: "site", Family: "replay",
		FixtureDigest: fixtureDigest, ToolDigest: verifierDigest, Mandatory: true,
	}
	checkVisible := spec.Check{
		PublicExpected: "north shown", Expected: "north shown", Unit: "page", Family: "visible-page",
		FixtureDigest: fixtureDigest, ToolDigest: verifierDigest, Mandatory: false,
	}
	checkReviewer := spec.Check{
		PublicExpected: "reviewed", Expected: "reviewed", Unit: "judgment", Family: "reviewer-review",
		ManualRole: "reviewer", Mandatory: false,
		Rubric: "Confirm the candidate behavior and the reviewer trial display and export match the approved scope.",
	}
	checkOperator := spec.Check{
		PublicExpected: "reviewed", Expected: "reviewed", Unit: "judgment", Family: "operator-review",
		ManualRole: "operator", Mandatory: false,
		Rubric: "Confirm the sealed candidate, trial receipt and machine evidence support accepting the package.",
	}
	runtimePolicyDigest := digestBytes([]byte("esf-v2-local-lab-policy-v1"))
	policy := factory.OrderPolicy{
		Project: "power",
		Repositories: map[string]factory.OrderRepository{
			"api": {Source: repoSource, Base: repoBase, Slug: "mitkox/esf"},
		},
		Approvals: factory.OrderApprovals{
			GatewayKey: intakePub, DecisionKey: decisionPub, ProofKey: proofPub,
			ProofKeyMode: factory.ProofKeyModeDedicated, ProofSocket: "/run/esf-v2/proof/proof.sock",
			Tenant: "4c1d2e3f-5a6b-4c7d-8e9f-102132435465", Conversation: "7a8b9c0d-1e2f-4a3b-9c8d-7e6f5a4b3c2d",
			People: map[string]factory.OrderPerson{
				"alice":   {Teams: "teams-alice", GitHub: "mitko-vasilev_abbemu", Roles: []string{"requester", "implementer"}},
				"bob":     {Teams: "teams-bob", GitHub: "mitkox", Roles: []string{"implementer", "reviewer"}},
				"carol":   {Teams: "teams-carol", GitHub: "mitkox-ai", Roles: []string{"operator", "reviewer"}},
				"dave":    {Teams: "teams-dave", GitHub: "mitko-vasilev_abbemu", Roles: []string{"reviewer"}},
				"sponsor": {Teams: "teams-sponsor", GitHub: "mitko-vasilev_abbemu", Roles: []string{"sponsor"}},
			},
		},
		Limits: factory.OrderLimits{
			LifetimeSeconds: 7200, Parallel: 4, Repairs: 2, MaxAttempts: 12,
			MaxCostMicros: 5000, AttemptMicros: 1000, VerificationMicros: 900,
		},
		ReadPublicKey: readPub,
		MaxRisk:       factory.RiskTierHumanApproval,
		RiskPolicy:    "standard", WorkType: "feature", Environment: "lab",
		PlanningMicros: 1000, MaxPlans: 8,
		Catalog: spec.Catalog{Checks: map[string]spec.Check{
			"replay": checkReplay, "visible-page": checkVisible,
			"reviewer-review": checkReviewer, "operator-review": checkOperator,
		}},
		ContextBytes: 64 << 10,
		Options: map[string]string{
			// The project ledger reserves a qualification package's four phases
			// up front while a job is in flight. These ceilings fund one
			// in-flight package and a sequentially driven three-order batch (the
			// lab retains the batch across sequential orders).
			"v2_budget": `{"schema":"esf/order/budget/policy/v2","ceiling_micros":15000,"order_ceiling_micros":5000,"account":"lab-budget","phases":{"planning":3000,"attempt":3000,"verification":3600,"repair":1000,"trial":1200},"max_plans":8,"max_attempts":12,"max_repairs":2,"max_trials":4,"v1_allowance_micros":0}`,
		},
		Runtime: factory.OrderRuntime{
			Template: templateID, PolicyDigest: runtimePolicyDigest,
			ControlURL: "https://192.168.0.16:18081/health",
			SocketPath: "/run/esf-observer/observer.sock",
			UID:        1000, TimeoutSeconds: 600,
			AllowOut:    []string{"192.168.0.16:80", "192.168.0.16:7443", "192.168.0.16:18081"},
			ObserverKey: observerPub,
			Planner:     factory.OrderProgram{Path: programs.Planning.Path, Digest: programs.Planning.Digest},
			Builder:     factory.OrderProgram{Path: programs.Builder.Path, Digest: programs.Builder.Digest},
			Installer:   factory.OrderProgram{Path: programs.Installer.Path, Digest: programs.Installer.Digest},
			Verifier:    factory.OrderProgram{Path: programs.Verifier.Path, Digest: programs.Verifier.Digest},
			Model:       "lab-model", Harness: "lab-agent", HarnessDigest: harnessDigest,
			PromptVersion: "v1", AgentDigest: agentDigest,
		},
		Teams: map[string]forge.TeamPolicy{
			"core": {Owner: "carol", Requester: "alice", Sponsor: "sponsor", MaxAgeSeconds: 3600},
		},
		V2IntakeKeys: map[string][]byte{
			string(chat.OrderPurposeRequest): intakePub, string(chat.OrderPurposeContribute): intakePub,
			string(chat.OrderPurposeInspect): readPub,
		},
	}
	policyRaw, err := json.MarshalIndent(policy, "", "  ")
	if err != nil {
		return err
	}
	policyRaw = append(policyRaw, '\n')
	if len(policyRaw) > 60_000 {
		return fmt.Errorf("policy JSON exceeds credential staging limit: %d", len(policyRaw))
	}
	mustWrite(filepath.Join(out, "policy.json"), policyRaw, 0o600)

	verifyCfg := factory.OrderV2VerificationConfig{
		Schema: factory.OrderV2VerificationConfigSchema, Version: factory.OrderV2VerificationConfigVersion,
		Project: "power", Queue: "power-v2-verification", Template: templateID, TimeoutSeconds: 300,
		AllowOut: []string{"192.168.0.16:80", "192.168.0.16:7443"}, ObserverSocket: "/run/esf-observer/observer.sock",
		AdmissionSocket: "/run/esf-v2/admission/admission.sock",
		ProfileFile:     "/etc/esf/v2-profile.json",
		InputDir:        "/var/lib/esf/verification/input", OutputDir: "/var/lib/esf/verification/output",
		Cube: factory.OrderV2VerificationCube{
			APIURL: "https://172.28.0.1:4001", TemplateID: templateID,
			ProxyNodeIP: "192.168.0.16", ProxyPortHTTP: 9443, ProxyScheme: "https",
		},
	}
	verifyRaw, err := json.MarshalIndent(verifyCfg, "", "  ")
	if err != nil {
		return err
	}
	verifyRaw = append(verifyRaw, '\n')
	mustWrite(filepath.Join(out, "v2-verification.json"), verifyRaw, 0o600)

	orderBase := `[temporal]
host_port = "172.28.0.1:7235"
namespace = "default"
task_queue = "factory"

[storage]
data_dir = "/tmp/factory-data"

[hardening]
acknowledge_open_egress = true
require_non_root = true
egress_canary_url = "https://192.168.0.17:18082/canary"
metadata_probe_url = "http://169.254.169.254/latest/meta-data/"
`
	coord := `schema_version = 1

[cube]
api_url = "https://172.28.0.1:4001"
template_id = "` + templateID + `"
proxy_node_ip = "192.168.0.16"
proxy_port_http = 9443
proxy_scheme = "https"
request_timeout = "60s"

[temporal]
host_port = "172.28.0.1:7235"
tls = true
namespace = "default"
task_queue = "factory"

[storage]
data_dir = "/tmp/factory-data"

[hardening]
acknowledge_open_egress = true
require_non_root = true
egress_canary_url = "https://192.168.0.17:18082/canary"
metadata_probe_url = "http://169.254.169.254/latest/meta-data/"

[repositories]
allowed = ["local:/var/lib/esf/sources/api"]
local_paths = ["/var/lib/esf/sources/api"]

[orders]
mode = "disabled"
queue = "orders"
repositories = ["local:/var/lib/esf/sources/api"]
policy_file = "/etc/esf/credentials/policy.json"
root = "/var/lib/esf/orders/private"
audit_root = "/var/lib/esf/order-audit/private"
key_file = "/etc/esf/credentials/journal-private.pem"
public_key = "/etc/esf/credentials/journal-public.pem"
permission_token_file = "/etc/esf/credentials/github-permissions"
v2_mode = "protected"
v2_queue = "power-v2"
v2_execution_queue = "power-v2-execution"
v2_verification_queue = "power-v2-verification"
v2_command_socket = "/run/esf-v2/command/command.sock"
v2_admission_socket = "/run/esf-v2/admission/admission.sock"
v2_trial_socket = "/run/esf-v2/trial/trial.sock"
v2_trial_relay = "192.168.0.16:7443"
v2_profile_file = "/etc/esf/v2-profile.json"
v2_verification_config_file = "/etc/esf/credentials/v2-verification.json"
v2_verification_input_dir = "/var/lib/esf/verification/input"
v2_verification_output_dir = "/var/lib/esf/verification/output"

[harnesses.lab-agent]
type = "generic"
executable = "/opt/esf/qualification/agent"
args = ["run", "{{model}}"]
model = "lab-model"
prompt_mode = "stdin_file"
timeout = "60s"

[policies.standard]
ceiling = "low"
approvals = { low = 0, human-approval = 1, high = 2 }
auto_merge = ["low"]
auto_deploy = []
required_permission = "write"
approval_lifetime = "24h"

[policies.standard.work_types.feature]
tier = "human-approval"
`
	mustWrite(filepath.Join(out, "coordinator.toml"), []byte(coord), 0o600)
	execCfg := `schema_version = 1

[temporal]
host_port = "172.28.0.1:7235"
tls = true
namespace = "default"
task_queue = "factory"

[storage]
data_dir = "/tmp/factory-data"

[orders]
mode = "disabled"
v2_mode = "protected"
v2_queue = "power-v2"
v2_execution_queue = "power-v2-execution"
v2_verification_queue = "power-v2-verification"
`
	mustWrite(filepath.Join(out, "execution.toml"), []byte(execCfg), 0o600)
	verifyToml := `schema_version = 1

[temporal]
host_port = "172.28.0.1:7235"
tls = true
namespace = "default"
task_queue = "factory"

[storage]
data_dir = "/tmp/factory-data"

[orders]
mode = "disabled"
v2_mode = "protected"
v2_queue = "power-v2"
v2_execution_queue = "power-v2-execution"
v2_verification_queue = "power-v2-verification"
v2_profile_file = "/etc/esf/v2-profile.json"
v2_verification_config_file = "/etc/esf/credentials/v2-verification.json"
`
	mustWrite(filepath.Join(out, "verification.toml"), []byte(verifyToml), 0o600)
	_ = orderBase

	// Host service configs.
	gateway := map[string]any{
		"project": "power", "console_url": "http://127.0.0.1:7331",
		"console_bearer_file":         "/etc/esf/v2/console.token",
		"listen_address":              "0.0.0.0:8443",
		"tls_cert_file":               "/etc/esf/v2/tls/gateway.crt",
		"tls_key_file":                "/etc/esf/v2/tls/gateway.key",
		"socket":                      "/run/esf-v2/operator/operator.sock",
		"operator_gid":                2000,
		"operator_registry_file":      "/etc/esf/v2/gateway/registry.json",
		"coordinator_socket":          "/run/esf-v2/command/command.sock",
		"trial_socket":                "/run/esf-v2/trial/trial.sock",
		"coordinator_public_key_file": "/etc/esf/v2/gateway/coordinator-public.pem",
		"trial_relay_ca_file":         "/etc/esf/v2/gateway/trial-relay-ca.pem",
		"intake_key_file":             "/etc/esf/v2/gateway/intake.key",
		"decision_key_file":           "/etc/esf/v2/gateway/decision.key",
		"read_key_file":               "/etc/esf/v2/gateway/read.key",
		"tenant_id":                   "4c1d2e3f-5a6b-4c7d-8e9f-102132435465", "team": "core", "sponsor": "sponsor",
		"conversation_id": "7a8b9c0d-1e2f-4a3b-9c8d-7e6f5a4b3c2d", "session_ttl_seconds": 1800, "bootstrap_ttl_seconds": 60,
	}
	mustJSON(filepath.Join(out, "gateway.json"), gateway, 0o600)
	registry := map[string]any{
		"schema": "esf/operator/registry/v1",
		"principals": []map[string]any{
			{"uid": 2001, "person": "alice", "project": "power", "roles": []string{"contributor", "reviewer"}, "teams_user_id": "teams-alice"},
			{"uid": 2002, "person": "bob", "project": "power", "roles": []string{"reviewer", "contributor", "trial"}, "teams_user_id": "teams-bob"},
			{"uid": 2003, "person": "carol", "project": "power", "roles": []string{"reviewer", "contributor"}, "teams_user_id": "teams-carol"},
			{"uid": 2004, "person": "dave", "project": "power", "roles": []string{"reader", "reviewer"}, "teams_user_id": "teams-dave"},
		},
	}
	mustJSON(filepath.Join(out, "registry.json"), registry, 0o600)
	proof := map[string]any{
		"project": "power", "policy_file": "/etc/esf/v2/proof/policy.json",
		"public_key_file": "/etc/esf/v2/proof/journal-public.pem",
		"proof_key_file":  "/etc/esf/v2/proof/proof.key",
		"profile_file":    "/etc/esf/v2/console/v2-profile.json",
		"journal_root":    "/var/lib/esf/orders/private/v2/power/journal",
		"audit_root":      "/var/lib/esf/order-audit/private/v2/power",
		"socket":          "/run/esf-v2/proof/proof.sock",
	}
	mustJSON(filepath.Join(out, "proof.json"), proof, 0o600)
	relay := map[string]any{
		"project": "power", "listen_address": "0.0.0.0:7443",
		"tls_cert_file": "/etc/esf/v2/tls/relay.crt", "tls_key_file": "/etc/esf/v2/tls/relay.key",
		"allowed_relays":              []string{"192.168.0.16:7443"},
		"allowed_origins":             []string{"https://trial.lab.example"},
		"coordinator_trial_socket":    "/run/esf-v2/trial/trial.sock",
		"coordinator_public_key_file": "/etc/esf/v2/relay/coordinator-public.pem",
		"check_timeout_seconds":       5,
	}
	mustJSON(filepath.Join(out, "relay.json"), relay, 0o600)
	consoleCfg := `schema_version = 1

[storage]
data_dir = "/tmp/console-data"

[repositories]
allowed = ["local:/var/lib/esf/sources/api"]
local_paths = ["/var/lib/esf/sources/api"]

[orders]
mode = "disabled"
queue = "orders"
repositories = ["local:/var/lib/esf/sources/api"]
policy_file = "/etc/esf/v2/console/policy.json"
public_key = "/etc/esf/v2/console/journal-public.pem"
root = "/var/lib/esf/orders/private"
audit_root = "/var/lib/esf/order-audit/private"
v2_mode = "protected"
v2_queue = "power-v2"
v2_execution_queue = "power-v2-execution"
v2_verification_queue = "power-v2-verification"
v2_profile_file = "/etc/esf/v2/console/v2-profile.json"
`
	mustWrite(filepath.Join(out, "console.toml"), []byte(consoleCfg), 0o600)
	token := digestBytes([]byte("esf-v2-local-console-bearer-v1"))[7:]
	mustWrite(filepath.Join(out, "console.token"), []byte(token+"\n"), 0o600)
	// Emit metadata for scripts.
	meta := map[string]any{
		"project": "power", "template": templateID, "repo_base": repoBase,
		"runtime_policy_digest": runtimePolicyDigest, "fixture_digest": fixtureDigest,
		"verifier_digest": verifierDigest, "harness_digest": harnessDigest,
		"agent_digest": agentDigest, "proof_pub_sha256": digestBytes(proofPub),
		"observer_pub_sha256": digestBytes(observerPub),
		"program_pins": map[string]factory.OrderV2ProgramPin{
			"planning": programs.Planning, "feedback": programs.Feedback, "builder": programs.Builder,
			"installer": programs.Installer, "verifier": programs.Verifier, "observer": programs.Observer,
			"sanitizer": programs.Sanitizer, "trial_client": programs.TrialClient, "trial_browser": programs.TrialBrowser,
			"agent": agentPin,
		},
	}
	mustJSON(filepath.Join(out, "meta.json"), meta, 0o600)
	_ = tlsDir
	return nil
}
