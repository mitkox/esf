package factory

// The factory owns risk. A work item can describe itself as anything, a forge
// label can claim anything, and a pull-request body can say anything; none of
// that is an input to this file. The tier is computed deterministically from
// the operator policy, the work type, the changed paths captured after the
// deterministic gates, the scope, the environment and the verification
// outcome.
//
// Triage records a provisional tier before implementation. The enforceable
// tier is recomputed from the captured patch before any approval or merge. A
// missing, invalid or unknown policy or work type fails closed to a human
// decision, and no policy can lower the tier of a path whose class is always
// human.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	pathpkg "path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/mitkox/esf/internal/tomlx"
)

// RiskTier is the operator policy's risk vocabulary.
//
// The order is the risk order. A tier at or below the policy ceiling may follow
// the policy's unattended path when the policy also lists it. A tier above the
// ceiling can never act unattended.
type RiskTier string

const (
	// RiskTierLow is the only tier the shipped example permits unattended, and
	// only for a patch inside the operator's docs or test allowlist.
	RiskTierLow RiskTier = "low"
	// RiskTierHumanApproval is at least one provider-verified human approval.
	RiskTierHumanApproval RiskTier = "human-approval"
	// RiskTierHigh is an always-human path class (CI, deploy, auth, payments,
	// migrations, policy, evidence helpers) or an operator-declared high-risk
	// work type.
	RiskTierHigh RiskTier = "high"
)

var riskTierOrder = []RiskTier{RiskTierLow, RiskTierHumanApproval, RiskTierHigh}

// Valid reports whether the tier is one this binary understands.
func (t RiskTier) Valid() bool {
	for _, candidate := range riskTierOrder {
		if candidate == t {
			return true
		}
	}
	return false
}

// Rank returns the risk order. An unknown tier ranks above every known tier, so
// it can never be mistaken for the least risky one.
func (t RiskTier) Rank() int {
	for i, candidate := range riskTierOrder {
		if candidate == t {
			return i
		}
	}
	return len(riskTierOrder)
}

// ParseRiskTier parses a configured tier exactly. There is deliberately no case
// folding or alias: a misspelled tier must fail closed, not become another tier.
func ParseRiskTier(value string) (RiskTier, error) {
	tier := RiskTier(strings.TrimSpace(value))
	if !tier.Valid() {
		return "", fmt.Errorf("unknown risk tier %q (want %s, %s or %s)", value, RiskTierLow, RiskTierHumanApproval, RiskTierHigh)
	}
	return tier, nil
}

// higherRiskTier returns the more serious of two tiers.
func higherRiskTier(a, b RiskTier) RiskTier {
	if b.Rank() > a.Rank() {
		return b
	}
	return a
}

// Repository permission vocabulary. The provider verifies the approver's
// permission; the approval record stores what was verified, and the factory
// requires at least the policy's configured level.
const (
	PermissionRead     = "read"
	PermissionTriage   = "triage"
	PermissionWrite    = "write"
	PermissionMaintain = "maintain"
	PermissionAdmin    = "admin"
)

var repositoryPermissionOrder = []string{PermissionRead, PermissionTriage, PermissionWrite, PermissionMaintain, PermissionAdmin}

// ParseRepositoryPermission parses a configured permission exactly.
func ParseRepositoryPermission(value string) (string, error) {
	permission := strings.TrimSpace(value)
	for _, candidate := range repositoryPermissionOrder {
		if permission == candidate {
			return permission, nil
		}
	}
	return "", fmt.Errorf("unknown repository permission %q (want read, triage, write, maintain or admin)", value)
}

func repositoryPermissionRank(permission string) int {
	for i, candidate := range repositoryPermissionOrder {
		if permission == candidate {
			return i
		}
	}
	return -1
}

// Risk policy defaults. They are named here so the validator, the evaluator,
// the example configuration and the operator guide cannot drift.
const (
	// DefaultRiskPolicyCeiling is the least permissive useful ceiling: only the
	// low tier may be listed for unattended action.
	DefaultRiskPolicyCeiling = RiskTierLow
	// DefaultRiskPolicyPermission is the repository permission an approval
	// needs unless the operator raises it.
	DefaultRiskPolicyPermission = PermissionWrite
	// DefaultRiskApprovalLifetime bounds how long a recorded approval stays
	// current.
	DefaultRiskApprovalLifetime = 24 * time.Hour
	// MinRiskApprovalLifetime and MaxRiskApprovalLifetime bound the operator's
	// configured lifetime.
	MinRiskApprovalLifetime = time.Minute
	MaxRiskApprovalLifetime = 30 * 24 * time.Hour
	// MaxRiskTierApprovals bounds the configured approval count.
	MaxRiskTierApprovals = 10
)

// defaultRiskApprovals returns the approval count for a tier when the policy
// does not override it. High-risk changes need two humans by default; the
// operator may lower or raise every value explicitly.
func defaultRiskApprovals(tier RiskTier) int {
	switch tier {
	case RiskTierLow:
		return 0
	case RiskTierHumanApproval:
		return 1
	case RiskTierHigh:
		return 2
	default:
		return 1
	}
}

// WorkTypeRisk is the operator's declared baseline for one work type.
type WorkTypeRisk struct {
	// Tier is the baseline risk tier for the work type. It is required: an
	// undeclared work type fails closed.
	Tier string `toml:"tier" json:"tier,omitempty"`
	// RequiresSpec makes triage produce the versioned spec artifact and makes
	// an approval bind its hash.
	RequiresSpec bool `toml:"requires_spec" json:"requires_spec,omitempty"`
}

// ScopeRisk narrows the policy for one tenancy scope.
type ScopeRisk struct {
	// Ceiling is the highest tier that may act unattended in this scope. A
	// scope may only narrow the policy ceiling, never widen it.
	Ceiling string `toml:"ceiling" json:"ceiling,omitempty"`
}

// RiskPolicy is one named, operator-owned risk policy.
//
// Everything here is operator configuration. A work item, payload, forge label
// or author cannot select, widen or lower any of it.
type RiskPolicy struct {
	// Ceiling is the highest risk tier that may follow an unattended path. It
	// defaults to low; anything above it always needs a human approval.
	Ceiling string `toml:"ceiling" json:"ceiling,omitempty"`
	// Approvals is how many provider-verified human approvals each tier needs.
	// A missing entry uses the default for the tier.
	Approvals map[string]int `toml:"approvals" json:"approvals,omitempty"`
	// AutoMerge lists the tiers the policy permits to merge without a human
	// approval. A listed tier above the ceiling is a configuration error.
	AutoMerge []string `toml:"auto_merge" json:"auto_merge,omitempty"`
	// AutoDeploy lists the tiers the policy permits to deploy without a human
	// approval. The deploy path is a later unit; the declaration is recorded so
	// the deploy path cannot widen itself when it lands.
	AutoDeploy []string `toml:"auto_deploy" json:"auto_deploy,omitempty"`
	// DocsAllowlist and TestAllowlist declare the only paths that may take the
	// unattended path. An empty list makes every changed path human.
	DocsAllowlist []string `toml:"docs_allowlist" json:"docs_allowlist,omitempty"`
	TestAllowlist []string `toml:"test_allowlist" json:"test_allowlist,omitempty"`
	// AlwaysHumanPaths adds path classes to the built-in always-human classes.
	// Entries can raise risk, never lower it.
	AlwaysHumanPaths []string `toml:"always_human_paths" json:"always_human_paths,omitempty"`
	// SensitiveEnvironments adds environment names that always need a human.
	// The built-in production names are always included.
	SensitiveEnvironments []string `toml:"sensitive_environments" json:"sensitive_environments,omitempty"`
	// RequiredPermission is the provider-verified repository permission an
	// approval needs. It defaults to write.
	RequiredPermission string `toml:"required_permission" json:"required_permission,omitempty"`
	// ApprovalLifetime bounds how long a recorded approval stays current.
	ApprovalLifetime tomlx.Duration `toml:"approval_lifetime" json:"approval_lifetime,omitempty"`
	// WorkTypes declares the recognized work types. An undeclared work type
	// fails closed.
	WorkTypes map[string]WorkTypeRisk `toml:"work_types" json:"work_types,omitempty"`
	// Scopes narrows the ceiling per tenancy scope.
	Scopes map[string]ScopeRisk `toml:"scopes" json:"scopes,omitempty"`
}

// builtinAlwaysHumanPaths are the path classes this binary always treats as
// high risk: CI and deploy configuration, authentication and payment code,
// migrations, the policy and approval code itself, verification gates and
// evidence helpers, and the lifecycle merge/deploy/evidence wiring they depend
// on. An operator can add classes but cannot remove these.
func builtinAlwaysHumanPaths() []string {
	return []string{
		".github/",
		".gitlab/",
		".gitlab-ci.yml",
		".circleci/",
		"Jenkinsfile",
		"azure-pipelines.yml",
		"deploy/",
		"deployments/",
		"infra/",
		"terraform/",
		"k8s/",
		"helm/",
		"charts/",
		"docker-compose.yml",
		"Dockerfile",
		"migrations/",
		"db/migrations/",
		"auth/",
		"internal/auth/",
		"internal/identity/",
		"payment/",
		"payments/",
		"billing/",
		"internal/payments/",
		"policies/",
		"policy/",
		"internal/policy/",
		"internal/factory/policy.go",
		"internal/factory/approval.go",
		"internal/factory/config.go",
		"internal/factory/example.toml",
		"internal/factory/lifecycle.go",
		"internal/factory/lifecycle_activities.go",
		"internal/factory/lifecycle_workflow.go",
		"internal/factory/merge.go",
		"internal/factory/worker.go",
		"internal/deploy/",
		"internal/evidence/",
		"internal/factory/audit.go",
		"internal/factory/hardening_evidence.go",
		"internal/verification/",
		"verification/",
	}
}

// defaultSensitiveEnvironments are the environment names that always need a
// human, even when the patch is docs-only.
func defaultSensitiveEnvironments() []string {
	return []string{"production", "prod"}
}

// Validate checks one named policy at configuration load. A policy that cannot
// be evaluated safely is refused rather than degraded.
func (p RiskPolicy) Validate(name string) error {
	label := "policies." + strings.TrimSpace(name)
	if strings.TrimSpace(name) == "" {
		return errors.New("policies: every policy needs a name")
	}
	var problems []string

	ceiling := DefaultRiskPolicyCeiling
	if raw := strings.TrimSpace(p.Ceiling); raw != "" {
		parsed, err := ParseRiskTier(raw)
		if err != nil {
			problems = append(problems, label+".ceiling: "+err.Error())
		} else {
			ceiling = parsed
		}
	}

	for _, key := range sortedStringKeys(p.Approvals) {
		if _, err := ParseRiskTier(key); err != nil {
			problems = append(problems, label+".approvals: "+err.Error())
			continue
		}
		if count := p.Approvals[key]; count < 0 || count > MaxRiskTierApprovals {
			problems = append(problems, fmt.Sprintf("%s.approvals.%s: approval count must be between 0 and %d", label, key, MaxRiskTierApprovals))
		}
	}

	for _, list := range []struct {
		field  string
		values []string
	}{{"auto_merge", p.AutoMerge}, {"auto_deploy", p.AutoDeploy}} {
		for _, raw := range list.values {
			tier, err := ParseRiskTier(raw)
			if err != nil {
				problems = append(problems, label+"."+list.field+": "+err.Error())
				continue
			}
			if tier.Rank() > ceiling.Rank() {
				problems = append(problems, fmt.Sprintf("%s.%s: tier %q is above the policy ceiling %q and can never act unattended", label, list.field, tier, ceiling))
			}
		}
	}

	for _, list := range []struct {
		field  string
		values []string
	}{{"docs_allowlist", p.DocsAllowlist}, {"test_allowlist", p.TestAllowlist}, {"always_human_paths", p.AlwaysHumanPaths}} {
		for _, pattern := range list.values {
			if err := validateRiskPathPattern(pattern); err != nil {
				problems = append(problems, fmt.Sprintf("%s.%s: %v", label, list.field, err))
			}
		}
	}
	// An allowlist entry that repeats an always-human class is contradictory:
	// always-human wins, so the entry can never apply. Refusing it at load keeps
	// the operator from believing they granted an exemption they did not.
	alwaysHuman := append(builtinAlwaysHumanPaths(), p.AlwaysHumanPaths...)
	for _, list := range []struct {
		field  string
		values []string
	}{{"docs_allowlist", p.DocsAllowlist}, {"test_allowlist", p.TestAllowlist}} {
		for _, pattern := range list.values {
			for _, human := range alwaysHuman {
				if sameRiskPathPattern(pattern, human) {
					problems = append(problems, fmt.Sprintf("%s.%s: pattern %q is also an always-human class; always-human wins, so the allowlist entry can never apply", label, list.field, strings.TrimSpace(pattern)))
				}
			}
		}
	}

	for _, environment := range p.SensitiveEnvironments {
		if strings.TrimSpace(environment) == "" {
			problems = append(problems, label+".sensitive_environments: an empty environment name is not allowed")
		}
	}

	if raw := strings.TrimSpace(p.RequiredPermission); raw != "" {
		if _, err := ParseRepositoryPermission(raw); err != nil {
			problems = append(problems, label+".required_permission: "+err.Error())
		}
	}

	if p.ApprovalLifetime < 0 {
		problems = append(problems, label+".approval_lifetime must not be negative")
	} else if lifetime := p.ApprovalLifetime.Std(); lifetime > 0 && (lifetime < MinRiskApprovalLifetime || lifetime > MaxRiskApprovalLifetime) {
		problems = append(problems, fmt.Sprintf("%s.approval_lifetime must be between %s and %s", label, MinRiskApprovalLifetime, MaxRiskApprovalLifetime))
	}

	if len(p.WorkTypes) == 0 {
		problems = append(problems, label+".work_types: at least one work type must be declared (an undeclared type fails closed to a human)")
	}
	for _, workType := range sortedStringKeys(p.WorkTypes) {
		if strings.TrimSpace(workType) == "" {
			problems = append(problems, label+".work_types: an empty work type name is not allowed")
			continue
		}
		if _, err := ParseRiskTier(p.WorkTypes[workType].Tier); err != nil {
			problems = append(problems, fmt.Sprintf("%s.work_types.%s.tier: %v", label, workType, err))
		}
	}

	for _, scope := range sortedStringKeys(p.Scopes) {
		if strings.TrimSpace(scope) == "" {
			problems = append(problems, label+".scopes: an empty scope name is not allowed")
			continue
		}
		raw := strings.TrimSpace(p.Scopes[scope].Ceiling)
		if raw == "" {
			problems = append(problems, fmt.Sprintf("%s.scopes.%s.ceiling is required", label, scope))
			continue
		}
		scoped, err := ParseRiskTier(raw)
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s.scopes.%s.ceiling: %v", label, scope, err))
			continue
		}
		if scoped.Rank() > ceiling.Rank() {
			problems = append(problems, fmt.Sprintf("%s.scopes.%s.ceiling: a scope may only narrow the policy ceiling %q", label, scope, ceiling))
		}
	}

	sort.Strings(problems)
	if len(problems) > 0 {
		return errors.New(strings.Join(problems, "; "))
	}
	return nil
}

// effective returns the normalized policy: defaults filled in and the built-in
// always-human classes merged. Its canonical JSON is what the policy digest
// covers, so the snapshot and the digest describe the same rules the evaluator
// applies.
func (p RiskPolicy) effective() RiskPolicy {
	out := RiskPolicy{
		Ceiling:            string(DefaultRiskPolicyCeiling),
		Approvals:          map[string]int{},
		WorkTypes:          map[string]WorkTypeRisk{},
		Scopes:             map[string]ScopeRisk{},
		RequiredPermission: DefaultRiskPolicyPermission,
		ApprovalLifetime:   tomlx.FromStd(DefaultRiskApprovalLifetime),
	}
	if tier, err := ParseRiskTier(p.Ceiling); err == nil {
		out.Ceiling = string(tier)
	}
	for _, tier := range riskTierOrder {
		out.Approvals[string(tier)] = p.approvalsFor(tier)
	}
	out.AutoMerge = normalizedRiskTiers(p.AutoMerge)
	out.AutoDeploy = normalizedRiskTiers(p.AutoDeploy)
	out.DocsAllowlist = sortedUniqueStrings(p.DocsAllowlist)
	out.TestAllowlist = sortedUniqueStrings(p.TestAllowlist)
	out.AlwaysHumanPaths = sortedUniqueStrings(append(builtinAlwaysHumanPaths(), p.AlwaysHumanPaths...))
	out.SensitiveEnvironments = sortedUniqueStrings(append(defaultSensitiveEnvironments(), p.SensitiveEnvironments...))
	if permission := strings.TrimSpace(p.RequiredPermission); permission != "" {
		out.RequiredPermission = permission
	}
	if p.ApprovalLifetime > 0 {
		out.ApprovalLifetime = p.ApprovalLifetime
	}
	for name, workType := range p.WorkTypes {
		out.WorkTypes[name] = WorkTypeRisk{
			Tier:         strings.TrimSpace(workType.Tier),
			RequiresSpec: workType.RequiresSpec,
		}
	}
	for name, scope := range p.Scopes {
		out.Scopes[name] = ScopeRisk{Ceiling: strings.TrimSpace(scope.Ceiling)}
	}
	return out
}

func (p RiskPolicy) ceiling() RiskTier {
	if tier, err := ParseRiskTier(p.Ceiling); err == nil {
		return tier
	}
	return DefaultRiskPolicyCeiling
}

func (p RiskPolicy) ceilingForScope(scope string) RiskTier {
	if override, ok := p.Scopes[strings.TrimSpace(scope)]; ok {
		if tier, err := ParseRiskTier(override.Ceiling); err == nil {
			return tier
		}
	}
	return p.ceiling()
}

func (p RiskPolicy) approvalsFor(tier RiskTier) int {
	if count, ok := p.Approvals[string(tier)]; ok {
		return count
	}
	return defaultRiskApprovals(tier)
}

func (p RiskPolicy) allowsAutoMerge(tier RiskTier) bool {
	for _, listed := range p.AutoMerge {
		if parsed, err := ParseRiskTier(listed); err == nil && parsed == tier {
			return true
		}
	}
	return false
}

// allowsAutoDeploy reports whether the policy lists this tier for an
// unattended deploy. It is the consumer of the declared auto_deploy list: the
// deploy phase stops at MERGED for any tier not listed here.
func (p RiskPolicy) allowsAutoDeploy(tier RiskTier) bool {
	for _, listed := range p.AutoDeploy {
		if parsed, err := ParseRiskTier(listed); err == nil && parsed == tier {
			return true
		}
	}
	return false
}

func (p RiskPolicy) isSensitiveEnvironment(environment string) bool {
	value := strings.TrimSpace(environment)
	if value == "" {
		return false
	}
	for _, candidate := range p.SensitiveEnvironments {
		if strings.EqualFold(strings.TrimSpace(candidate), value) {
			return true
		}
	}
	return false
}

// RiskPolicySnapshot is the resolved policy a change is evaluated against.
//
// Workflow code cannot read configuration, so intake resolves one snapshot per
// change, records it durably and the workflow decisions replay from it. The
// digest is over the normalized policy, so a later policy change produces a
// different digest and cannot authorize a merge.
type RiskPolicySnapshot struct {
	Name             string     `json:"name"`
	Digest           string     `json:"digest,omitempty"`
	Policy           RiskPolicy `json:"policy"`
	FailClosedReason string     `json:"fail_closed_reason,omitempty"`
}

// RiskPolicySnapshot resolves the named policy for a change. A missing name, an
// unknown name or an invalid policy yields a snapshot that fails closed; it is
// never silently replaced by a default policy.
func (c Config) RiskPolicySnapshot(name string) RiskPolicySnapshot {
	snapshot := RiskPolicySnapshot{Name: strings.TrimSpace(name)}
	if snapshot.Name == "" {
		snapshot.FailClosedReason = "no risk policy was selected by the operator mapping"
		return snapshot
	}
	policy, ok := c.Policies[snapshot.Name]
	if !ok {
		snapshot.FailClosedReason = fmt.Sprintf("risk policy %q is not configured", snapshot.Name)
		return snapshot
	}
	if err := policy.Validate(snapshot.Name); err != nil {
		snapshot.FailClosedReason = err.Error()
		return snapshot
	}
	effective := policy.effective()
	digest, err := riskPolicyDigest(effective)
	if err != nil {
		snapshot.FailClosedReason = "risk policy digest could not be computed: " + err.Error()
		return snapshot
	}
	snapshot.Policy = effective
	snapshot.Digest = digest
	return snapshot
}

// validateRiskPolicies checks every configured risk policy at load. Its
// semantic checks run only while the lifecycle is enabled, so a disabled
// lifecycle changes no direct-run behavior; the TOML section is still decoded,
// so a malformed section remains a configuration error.
func (c Config) validateRiskPolicies() []string {
	var problems []string
	for _, name := range sortedStringKeys(c.Policies) {
		policy := c.Policies[name]
		if err := policy.Validate(name); err != nil {
			problems = append(problems, err.Error())
			continue
		}
		for _, scope := range sortedStringKeys(policy.Scopes) {
			if _, ok := c.Scopes[scope]; !ok {
				problems = append(problems, fmt.Sprintf("policies.%s.scopes.%s: scope is not configured", name, scope))
			}
		}
	}
	sort.Strings(problems)
	return problems
}

// failClosedReason reports why the snapshot cannot authorize the unattended
// path, or an empty string when it is usable.
func (s RiskPolicySnapshot) failClosedReason() string {
	if reason := strings.TrimSpace(s.FailClosedReason); reason != "" {
		return reason
	}
	if strings.TrimSpace(s.Name) == "" {
		return "no risk policy was selected for this change"
	}
	if strings.TrimSpace(s.Digest) == "" {
		return fmt.Sprintf("risk policy %q has no resolved digest", s.Name)
	}
	return ""
}

// RiskDecision is the deterministic result of evaluating one change.
type RiskDecision struct {
	// Tier is the enforceable tier.
	Tier RiskTier `json:"tier"`
	// RequiredApprovals is how many provider-verified human approvals the tier
	// needs. A non-zero value always means a human decision.
	RequiredApprovals int `json:"required_approvals"`
	// RequiresSpec reports that the versioned spec artifact is mandatory.
	RequiresSpec bool `json:"requires_spec,omitempty"`
	// AutoApprove reports that the policy permits the unattended path.
	AutoApprove bool `json:"auto_approve,omitempty"`
	// FailClosed reports that missing or unusable inputs forced a human.
	FailClosed bool `json:"fail_closed,omitempty"`
	// Reason is operator-facing and recorded in the change history.
	Reason string `json:"reason,omitempty"`
	// Evidence lists the rules that produced the tier.
	Evidence []string `json:"evidence,omitempty"`
}

// Provisional computes the pre-implementation decision from the work type,
// scope and environment only. It cannot know the changed paths, so it never
// authorizes the unattended path for a source change by itself.
func (s RiskPolicySnapshot) Provisional(workType, scope, environment string) RiskDecision {
	if reason := s.failClosedReason(); reason != "" {
		return RiskDecision{
			Tier:              RiskTierHumanApproval,
			RequiredApprovals: 1,
			RequiresSpec:      true,
			FailClosed:        true,
			Reason:            reason + "; failing closed to a human decision",
		}
	}
	declared, ok := s.Policy.WorkTypes[strings.TrimSpace(workType)]
	if !ok {
		return RiskDecision{
			Tier:              RiskTierHumanApproval,
			RequiredApprovals: 1,
			RequiresSpec:      true,
			FailClosed:        true,
			Reason:            fmt.Sprintf("work type %q is not declared by risk policy %q; failing closed to a human decision", workType, s.Name),
		}
	}
	tier, err := ParseRiskTier(declared.Tier)
	if err != nil {
		return RiskDecision{
			Tier:              RiskTierHumanApproval,
			RequiredApprovals: 1,
			RequiresSpec:      true,
			FailClosed:        true,
			Reason:            fmt.Sprintf("work type %q has an unusable tier in risk policy %q: %v; failing closed to a human decision", workType, s.Name, err),
		}
	}
	var evidence []string
	humanRequired := false
	if s.Policy.isSensitiveEnvironment(environment) {
		tier = higherRiskTier(tier, RiskTierHumanApproval)
		humanRequired = true
		evidence = append(evidence, fmt.Sprintf("environment %q always needs a human decision", strings.TrimSpace(environment)))
	}
	return s.decide(tier, scope, declared.RequiresSpec || tier == RiskTierHigh, humanRequired, false, "", evidence)
}

// decide turns a tier into approvals and an autonomy verdict. humanRequired
// forces at least one human approval regardless of the configured count; it is
// set by facts the policy may not override, such as a sensitive environment or
// a changed path outside the docs or test allowlist.
func (s RiskPolicySnapshot) decide(tier RiskTier, scope string, requiresSpec, humanRequired, failClosed bool, reason string, evidence []string) RiskDecision {
	ceiling := s.Policy.ceilingForScope(scope)
	required := s.Policy.approvalsFor(tier)
	if humanRequired && required < 1 {
		required = 1
	}
	auto := !failClosed && required == 0 && tier.Rank() <= ceiling.Rank() && s.Policy.allowsAutoMerge(tier)
	if !auto && required == 0 {
		required = 1
	}
	reasons := make([]string, 0, 2)
	if strings.TrimSpace(reason) != "" {
		reasons = append(reasons, reason)
	}
	if auto {
		reasons = append(reasons, fmt.Sprintf("risk policy %q (%s) permits auto-merge for tier %s", s.Name, s.Digest, tier))
	} else if required > 0 {
		reasons = append(reasons, fmt.Sprintf("risk policy %q requires %d provider-verified human approval(s) for tier %s", s.Name, required, tier))
	}
	if tier.Rank() > ceiling.Rank() {
		reasons = append(reasons, fmt.Sprintf("tier %s is above the operator ceiling %s", tier, ceiling))
	}
	if len(evidence) > 0 {
		reasons = append(reasons, "evidence: "+strings.Join(evidence, "; "))
	}
	return RiskDecision{
		Tier:              tier,
		RequiredApprovals: required,
		RequiresSpec:      requiresSpec,
		AutoApprove:       auto,
		FailClosed:        failClosed,
		Reason:            strings.Join(reasons, "; "),
		Evidence:          evidence,
	}
}

// RiskFacts is the complete input to the enforceable evaluation.
//
// ChangedPaths must come from the captured patch artifact, never from the agent
// or the work item. Labels and Title are recorded evidence only: they are
// accepted so the boundary is explicit, and the evaluator never reads them.
type RiskFacts struct {
	WorkType    string
	Scope       string
	Environment string
	// VerificationSucceeded reports that the deterministic gates passed.
	VerificationSucceeded bool
	// ChangedPaths are the repository-relative paths parsed from the captured
	// patch, including both sides of a rename and every binary path.
	ChangedPaths []string
	// Labels and Title are ignored by construction.
	Labels []string
	Title  string
}

// EvaluateRisk computes the enforceable tier from the captured facts. It fails
// closed when the captured patch is empty or unreadable, when verification did
// not pass, or when an approval requirement cannot be established.
func EvaluateRisk(snapshot RiskPolicySnapshot, facts RiskFacts) RiskDecision {
	provisional := snapshot.Provisional(facts.WorkType, facts.Scope, facts.Environment)
	if reason := snapshot.failClosedReason(); reason != "" || provisional.FailClosed {
		return provisional
	}
	if !facts.VerificationSucceeded {
		return snapshot.decide(higherRiskTier(provisional.Tier, RiskTierHumanApproval), facts.Scope, provisional.RequiresSpec, true, true,
			"deterministic verification did not pass", provisional.Evidence)
	}
	paths := normalizedChangedPaths(facts.ChangedPaths)
	if len(paths) == 0 {
		return snapshot.decide(higherRiskTier(provisional.Tier, RiskTierHumanApproval), facts.Scope, provisional.RequiresSpec, true, true,
			"the captured patch records no changed paths", provisional.Evidence)
	}
	return snapshot.evaluateCapturedPaths(provisional, facts.Scope, facts.Environment, paths)
}

// evaluateCapturedPaths raises a provisional decision from the captured paths
// alone. It never reads a product check. EvaluateRisk calls it only after its
// verification gate; the V2 attempt settlement calls it directly so a failed
// product check cannot skip the cumulative path decision.
func (s RiskPolicySnapshot) evaluateCapturedPaths(provisional RiskDecision, scope, environment string, paths []string) RiskDecision {
	tier := provisional.Tier
	humanRequired := s.Policy.isSensitiveEnvironment(environment)
	evidence := append([]string(nil), provisional.Evidence...)
	for _, candidate := range paths {
		// Always-human classes win over every allowlist. A docs or test
		// pattern that also matches a sensitive name (for example `*.md`
		// matching `.github/README.md`) must never lower the tier.
		if s.pathAlwaysHuman(candidate) {
			tier = higherRiskTier(tier, RiskTierHigh)
			humanRequired = true
			evidence = append(evidence, candidate+" is an always-human path class")
			continue
		}
		if s.pathAllowed(candidate) {
			continue
		}
		tier = higherRiskTier(tier, RiskTierHumanApproval)
		humanRequired = true
		evidence = append(evidence, candidate+" is outside the docs or test allowlist")
	}
	sort.Strings(evidence)
	return s.decide(tier, scope, provisional.RequiresSpec || tier == RiskTierHigh, humanRequired, false, "", evidence)
}

// V2RiskGrant is the part of the frozen authorization a captured-path risk
// decision compares against. Votes counts the distinct eligible principals the
// owner approved for the scope; a change needing more approval than that has no
// authority and must hold.
type V2RiskGrant struct {
	MaxRisk string `json:"max_risk"`
	Votes   int    `json:"votes"`
}

// V2RiskAdmission is the pre-credit verdict on the cumulative captured paths.
// Admitted is false whenever the tier, required votes or the policy facts
// cannot be established; Hold names the operator-facing reason.
type V2RiskAdmission struct {
	Decision   RiskDecision `json:"decision"`
	Admitted   bool         `json:"admitted"`
	Hold       string       `json:"hold,omitempty"`
	Cumulative []string     `json:"cumulative"`
}

// V2EvaluateCapturedRisk decides the risk of every path captured so far,
// independently of any product check. Callers must pass the cumulative paths,
// including both sides of renames. It holds when the policy or grant cannot be
// read, when no path was captured, when the tier exceeds the grant or when the
// required votes exceed the grant.
func V2EvaluateCapturedRisk(snapshot RiskPolicySnapshot, workType, scope, environment string, captured []string, grant V2RiskGrant) V2RiskAdmission {
	paths := normalizedChangedPaths(captured)
	admission := V2RiskAdmission{Cumulative: paths}
	maxRisk, err := ParseRiskTier(grant.MaxRisk)
	if err != nil {
		admission.Hold = "the frozen scope risk ceiling is unusable"
		admission.Decision = snapshot.Provisional(workType, scope, environment)
		return admission
	}
	if grant.Votes < 0 {
		admission.Hold = "the frozen scope vote grant is unusable"
		admission.Decision = snapshot.Provisional(workType, scope, environment)
		return admission
	}
	provisional := snapshot.Provisional(workType, scope, environment)
	if reason := snapshot.failClosedReason(); reason != "" || provisional.FailClosed {
		admission.Decision = provisional
		admission.Hold = "the captured-path risk policy is unavailable"
		return admission
	}
	if len(paths) == 0 {
		admission.Decision = snapshot.decide(higherRiskTier(provisional.Tier, RiskTierHumanApproval), scope, provisional.RequiresSpec, true, true,
			"the captured change records no paths", provisional.Evidence)
		admission.Hold = "the cumulative captured change has no paths"
		return admission
	}
	decision := snapshot.evaluateCapturedPaths(provisional, scope, environment, paths)
	admission.Decision = decision
	switch {
	case decision.FailClosed:
		admission.Hold = "the captured-path risk decision could not be determined"
	case decision.Tier.Rank() > maxRisk.Rank():
		admission.Hold = fmt.Sprintf("risk tier %s exceeds the granted %s", decision.Tier, maxRisk)
	case decision.RequiredApprovals > grant.Votes:
		admission.Hold = fmt.Sprintf("%d risk approvals exceed the %d granted votes", decision.RequiredApprovals, grant.Votes)
	default:
		admission.Admitted = true
	}
	return admission
}

// pathAllowed reports whether the candidate is inside the operator's docs or
// test allowlist.
func (s RiskPolicySnapshot) pathAllowed(candidate string) bool {
	for _, pattern := range s.Policy.DocsAllowlist {
		if matchRiskPath(pattern, candidate) {
			return true
		}
	}
	for _, pattern := range s.Policy.TestAllowlist {
		if matchRiskPath(pattern, candidate) {
			return true
		}
	}
	return false
}

// pathAlwaysHuman reports whether the candidate is in a built-in or
// operator-declared always-human class.
func (s RiskPolicySnapshot) pathAlwaysHuman(candidate string) bool {
	for _, pattern := range s.Policy.AlwaysHumanPaths {
		if matchRiskPath(pattern, candidate) {
			return true
		}
	}
	return false
}

// validateRiskPathPattern rejects a pattern that could not match a repository-
// relative path or that tries to traverse out of the tree.
func validateRiskPathPattern(pattern string) error {
	raw := strings.TrimSpace(pattern)
	if raw == "" {
		return errors.New("pattern is empty")
	}
	cleaned := strings.ReplaceAll(raw, "\\", "/")
	if strings.HasPrefix(cleaned, "/") {
		return fmt.Errorf("pattern %q must be repository-relative", raw)
	}
	for _, segment := range strings.Split(cleaned, "/") {
		if segment == ".." {
			return fmt.Errorf("pattern %q must not traverse", raw)
		}
	}
	return nil
}

// sameRiskPathPattern reports whether two configured patterns describe the
// same path class after the normalization the matcher applies. It is used to
// refuse an allowlist entry that duplicates an always-human class.
func sameRiskPathPattern(a, b string) bool {
	normalize := func(value string) string {
		value = strings.TrimPrefix(strings.ReplaceAll(strings.TrimSpace(value), "\\", "/"), "./")
		return strings.TrimSuffix(value, "/")
	}
	left, right := normalize(a), normalize(b)
	return left != "" && left == right
}

// matchRiskPath matches a repository-relative path against one operator
// pattern. A pattern with a trailing slash is a directory prefix, a pattern
// without a slash matches the base name (and a directory prefix), and a
// wildcard pattern uses path-style globbing.
func matchRiskPath(pattern, candidate string) bool {
	pattern = strings.TrimPrefix(strings.ReplaceAll(strings.TrimSpace(pattern), "\\", "/"), "./")
	candidate = strings.TrimPrefix(strings.ReplaceAll(strings.TrimSpace(candidate), "\\", "/"), "./")
	if pattern == "" || candidate == "" {
		return false
	}
	if strings.HasSuffix(pattern, "/") {
		dir := strings.TrimSuffix(pattern, "/")
		return candidate == dir || strings.HasPrefix(candidate, dir+"/")
	}
	wildcard := strings.ContainsAny(pattern, "*?[")
	if !strings.Contains(pattern, "/") {
		if wildcard {
			if matched, err := pathpkg.Match(pattern, candidate); err == nil && matched {
				return true
			}
			matched, err := pathpkg.Match(pattern, pathpkg.Base(candidate))
			return err == nil && matched
		}
		return candidate == pattern || pathpkg.Base(candidate) == pattern || strings.HasPrefix(candidate, pattern+"/")
	}
	if wildcard {
		matched, err := pathpkg.Match(pattern, candidate)
		return err == nil && matched
	}
	return candidate == pattern || strings.HasPrefix(candidate, pattern+"/")
}

// normalizedChangedPaths trims, de-duplicates and sorts parsed paths so the
// same patch always produces the same evidence.
func normalizedChangedPaths(paths []string) []string {
	seen := make(map[string]bool, len(paths))
	out := make([]string, 0, len(paths))
	for _, candidate := range paths {
		cleaned := strings.TrimPrefix(strings.ReplaceAll(strings.TrimSpace(candidate), "\\", "/"), "./")
		if cleaned == "" || seen[cleaned] {
			continue
		}
		seen[cleaned] = true
		out = append(out, cleaned)
	}
	sort.Strings(out)
	return out
}

func normalizedRiskTiers(values []string) []string {
	seen := make(map[string]bool, len(values))
	out := make([]string, 0, len(values))
	for _, raw := range values {
		tier, err := ParseRiskTier(raw)
		if err != nil {
			continue
		}
		if seen[string(tier)] {
			continue
		}
		seen[string(tier)] = true
		out = append(out, string(tier))
	}
	sort.Strings(out)
	return out
}

func sortedUniqueStrings(values []string) []string {
	seen := make(map[string]bool, len(values))
	out := make([]string, 0, len(values))
	for _, raw := range values {
		trimmed := strings.TrimSpace(strings.ReplaceAll(raw, "\\", "/"))
		if trimmed == "" || seen[trimmed] {
			continue
		}
		seen[trimmed] = true
		out = append(out, trimmed)
	}
	sort.Strings(out)
	return out
}

func sortedStringKeys[V any](values map[string]V) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

// ── Captured patch parsing ──────────────────────────────────────────────────

// ErrEmptyPatch reports a patch artifact with no content. An empty captured
// patch cannot establish a low-risk change, so it fails closed.
var ErrEmptyPatch = errors.New("captured patch is empty")

// ParsePatchPaths extracts every repository path a captured unified diff
// touches: adds, deletes, renames, copies and binary files. Both sides of a
// rename are returned, because deleting a sensitive path is as sensitive as
// editing it. A malformed patch is an error and the caller fails closed.
//
// The reader is hunk-aware: a removed line whose content begins with "-- "
// renders as a "--- " line and an added line whose content begins with "++ "
// renders as a "+++ " line, so a "--- "/"+++ " marker is only a file header
// outside a hunk. An absolute path or a path that traverses out of the
// repository is malformed, not normalized silently.
func ParsePatchPaths(patch []byte) ([]string, error) {
	if len(bytes.TrimSpace(patch)) == 0 {
		return nil, ErrEmptyPatch
	}
	var paths []string
	seen := make(map[string]bool)
	var pathErr error
	add := func(raw string, side patchPathSide) {
		if pathErr != nil {
			return
		}
		cleaned, err := normalizePatchPath(raw, side)
		if err != nil {
			pathErr = err
			return
		}
		if cleaned == "" || seen[cleaned] {
			return
		}
		if err := validatePatchPath(cleaned); err != nil {
			pathErr = err
			return
		}
		seen[cleaned] = true
		paths = append(paths, cleaned)
	}
	sawFileHeader := false
	inHunk := false
	remainingOld, remainingNew := 0, 0
	for _, rawLine := range strings.Split(string(patch), "\n") {
		line := strings.TrimRight(rawLine, "\r")
		if inHunk {
			switch {
			case strings.HasPrefix(line, "diff --git "):
				// A new file section always ends the previous hunk, even when a
				// truncated patch left the declared line counts unconsumed.
				inHunk = false
			case strings.HasPrefix(line, "@@"):
				// A hunk header cannot start a hunk body line, so this is a new
				// hunk of the same file (or a malformed count). Parse it.
				oldCount, newCount, err := parseHunkHeader(line)
				if err != nil {
					return nil, err
				}
				remainingOld, remainingNew = oldCount, newCount
				continue
			case strings.HasPrefix(line, `\`):
				// "\ No newline at end of file" carries no line.
				continue
			default:
				switch {
				case strings.HasPrefix(line, "-"):
					remainingOld--
				case strings.HasPrefix(line, "+"):
					remainingNew--
				default:
					// A context line, including an empty line whose leading
					// space was stripped in transit.
					remainingOld--
					remainingNew--
				}
				if remainingOld < 0 || remainingNew < 0 {
					return nil, fmt.Errorf("malformed patch: hunk body exceeds the line counts in its header at %q", line)
				}
				if remainingOld == 0 && remainingNew == 0 {
					inHunk = false
				}
				continue
			}
		}
		switch {
		case strings.HasPrefix(line, "diff --git "):
			oldPath, newPath, err := parseDiffGitHeader(strings.TrimPrefix(line, "diff --git "))
			if err != nil {
				return nil, err
			}
			add(oldPath, patchPathOld)
			add(newPath, patchPathNew)
			sawFileHeader = true
		case strings.HasPrefix(line, "--- "):
			candidate, err := parsePatchMarker(strings.TrimPrefix(line, "--- "), patchPathOld)
			if err != nil {
				return nil, err
			}
			add(candidate, patchPathNone)
			sawFileHeader = true
		case strings.HasPrefix(line, "+++ "):
			candidate, err := parsePatchMarker(strings.TrimPrefix(line, "+++ "), patchPathNew)
			if err != nil {
				return nil, err
			}
			add(candidate, patchPathNone)
			sawFileHeader = true
		case strings.HasPrefix(line, "rename from "), strings.HasPrefix(line, "rename to "),
			strings.HasPrefix(line, "copy from "), strings.HasPrefix(line, "copy to "):
			fields := strings.SplitN(line, " ", 3)
			if len(fields) != 3 {
				return nil, fmt.Errorf("malformed patch: unreadable header %q", line)
			}
			add(fields[2], patchPathNone)
			sawFileHeader = true
		case strings.HasPrefix(line, "Binary files "):
			oldPath, newPath, err := parseBinaryFilesHeader(strings.TrimPrefix(line, "Binary files "))
			if err != nil {
				return nil, err
			}
			add(oldPath, patchPathOld)
			add(newPath, patchPathNew)
			sawFileHeader = true
		case strings.HasPrefix(line, "@@"):
			if !sawFileHeader {
				return nil, errors.New("malformed patch: hunk header before any file header")
			}
			oldCount, newCount, err := parseHunkHeader(line)
			if err != nil {
				return nil, err
			}
			remainingOld, remainingNew = oldCount, newCount
			inHunk = true
		}
		if pathErr != nil {
			return nil, pathErr
		}
	}
	if len(paths) == 0 {
		return nil, errors.New("malformed patch: no file paths were found")
	}
	sort.Strings(paths)
	return paths, nil
}

// patchPathSide selects the a/ or b/ prefix git uses for one side of a diff.
type patchPathSide int

const (
	// patchPathNone is a raw path: rename/copy headers carry no prefix.
	patchPathNone patchPathSide = iota
	// patchPathOld is the pre-image side; its prefix is "a/".
	patchPathOld
	// patchPathNew is the post-image side; its prefix is "b/".
	patchPathNew
)

// parseHunkHeader reads the two declared line counts of a `@@ -a,b +c,d @@`
// header. An omitted count means one line, exactly as unified diff defines it.
func parseHunkHeader(line string) (int, int, error) {
	rest := strings.TrimPrefix(line, "@@")
	end := strings.Index(rest, "@@")
	if end < 0 {
		return 0, 0, fmt.Errorf("malformed patch: unreadable hunk header %q", line)
	}
	fields := strings.Fields(rest[:end])
	if len(fields) != 2 || !strings.HasPrefix(fields[0], "-") || !strings.HasPrefix(fields[1], "+") {
		return 0, 0, fmt.Errorf("malformed patch: unreadable hunk header %q", line)
	}
	oldCount, err := parseHunkCount(fields[0][1:])
	if err != nil {
		return 0, 0, fmt.Errorf("malformed patch: %v in hunk header %q", err, line)
	}
	newCount, err := parseHunkCount(fields[1][1:])
	if err != nil {
		return 0, 0, fmt.Errorf("malformed patch: %v in hunk header %q", err, line)
	}
	return oldCount, newCount, nil
}

// parseHunkCount parses one `start[,count]` range declaration.
func parseHunkCount(spec string) (int, error) {
	parts := strings.SplitN(spec, ",", 2)
	if len(parts) != 2 {
		if _, err := strconv.Atoi(parts[0]); err != nil {
			return 0, fmt.Errorf("invalid hunk range %q", spec)
		}
		return 1, nil
	}
	if _, err := strconv.Atoi(parts[0]); err != nil {
		return 0, fmt.Errorf("invalid hunk range %q", spec)
	}
	count, err := strconv.Atoi(parts[1])
	if err != nil || count < 0 {
		return 0, fmt.Errorf("invalid hunk range %q", spec)
	}
	return count, nil
}

// parseDiffGitHeader reads the two paths of a `diff --git` line. Git quotes a
// path containing unusual characters, so the reader honours its C quoting.
func parseDiffGitHeader(rest string) (string, string, error) {
	tokens, err := splitGitPathTokens(rest)
	if err != nil {
		return "", "", err
	}
	if len(tokens) != 2 {
		return "", "", fmt.Errorf("malformed patch: diff --git header has %d paths, want 2", len(tokens))
	}
	return tokens[0], tokens[1], nil
}

// parseBinaryFilesHeader reads `a/old and b/new differ`.
func parseBinaryFilesHeader(rest string) (string, string, error) {
	rest = strings.TrimSuffix(rest, " differ")
	parts := strings.SplitN(rest, " and ", 2)
	if len(parts) != 2 {
		return "", "", fmt.Errorf("malformed patch: unreadable binary file header %q", rest)
	}
	return parts[0], parts[1], nil
}

// splitGitPathTokens splits a git path list, decoding C-quoted tokens.
func splitGitPathTokens(value string) ([]string, error) {
	var tokens []string
	for i := 0; i < len(value); {
		for i < len(value) && (value[i] == ' ' || value[i] == '\t') {
			i++
		}
		if i >= len(value) {
			break
		}
		if value[i] == '"' {
			start := i
			i++
			for i < len(value) {
				if value[i] == '\\' {
					i += 2
					continue
				}
				if value[i] == '"' {
					i++
					break
				}
				i++
			}
			if i > len(value) || value[i-1] != '"' {
				return nil, fmt.Errorf("malformed patch: unterminated quoted path %q", value[start:])
			}
			tokens = append(tokens, value[start:i])
			continue
		}
		start := i
		for i < len(value) && value[i] != ' ' && value[i] != '\t' {
			i++
		}
		tokens = append(tokens, value[start:i])
	}
	return tokens, nil
}

// parsePatchMarker strips a diff prefix and the optional timestamp from a
// `---`/`+++` marker line. /dev/null means the file did not exist on that side.
func parsePatchMarker(value string, side patchPathSide) (string, error) {
	if value == "" || value == "/dev/null" {
		return "", nil
	}
	if strings.HasPrefix(value, `"`) {
		tokens, err := splitGitPathTokens(value)
		if err != nil {
			return "", err
		}
		if len(tokens) != 1 {
			return "", fmt.Errorf("malformed patch: unreadable file marker %q", value)
		}
		return normalizePatchPath(tokens[0], side)
	}
	if index := strings.IndexByte(value, '\t'); index >= 0 {
		value = value[:index]
	}
	return normalizePatchPath(value, side)
}

// normalizePatchPath turns a git path token into a repository-relative path.
// Exactly the prefix of the side the token belongs to is stripped: a file
// literally named "a/b.go" keeps its first segment when it names the new side.
func normalizePatchPath(raw string, side patchPathSide) (string, error) {
	value := raw
	if value == "" || value == "/dev/null" {
		return "", nil
	}
	if strings.HasPrefix(value, `"`) {
		unquoted, err := unquoteGitPath(value)
		if err != nil {
			return "", fmt.Errorf("malformed patch: %w", err)
		}
		value = unquoted
	}
	// Git patch paths are slash-separated. A backslash is not a separator in a
	// repository path, so a token carrying one is malformed input rather than a
	// different spelling of an allowlisted path.
	if strings.Contains(value, "\\") {
		return "", fmt.Errorf("malformed patch: path %q contains a backslash", value)
	}
	value = strings.TrimPrefix(value, "./")
	switch side {
	case patchPathOld:
		value = strings.TrimPrefix(value, "a/")
	case patchPathNew:
		value = strings.TrimPrefix(value, "b/")
	}
	if strings.TrimSpace(value) != value || strings.IndexFunc(value, unicode.IsControl) >= 0 {
		return "", fmt.Errorf("malformed patch: ambiguous whitespace or control character in %q", value)
	}
	return value, nil
}

// validatePatchPath refuses a path that is absolute or that traverses out of
// the repository. A capture that names such a path is malformed evidence, so
// the caller fails closed instead of evaluating a different path.
func validatePatchPath(candidate string) error {
	if candidate == "" {
		return errors.New("malformed patch: empty path")
	}
	if strings.HasPrefix(candidate, "/") {
		return fmt.Errorf("malformed patch: absolute path %q is refused", candidate)
	}
	for _, segment := range strings.Split(candidate, "/") {
		if segment == ".." {
			return fmt.Errorf("malformed patch: path %q traverses out of the repository", candidate)
		}
	}
	if strings.ContainsRune(candidate, 0) {
		return fmt.Errorf("malformed patch: path %q contains a NUL byte", candidate)
	}
	return nil
}

// unquoteGitPath decodes a git C-quoted path.
func unquoteGitPath(value string) (string, error) {
	if len(value) < 2 || value[0] != '"' || value[len(value)-1] != '"' {
		return "", errors.New("not a quoted path")
	}
	var builder strings.Builder
	for i := 1; i < len(value)-1; i++ {
		if value[i] != '\\' {
			builder.WriteByte(value[i])
			continue
		}
		i++
		if i >= len(value)-1 {
			return "", errors.New("trailing escape in quoted path")
		}
		switch value[i] {
		case 'a':
			builder.WriteByte('\a')
		case 'b':
			builder.WriteByte('\b')
		case 'f':
			builder.WriteByte('\f')
		case 'n':
			builder.WriteByte('\n')
		case 't':
			builder.WriteByte('\t')
		case 'r':
			builder.WriteByte('\r')
		case 'v':
			builder.WriteByte('\v')
		case '\\':
			builder.WriteByte('\\')
		case '"':
			builder.WriteByte('"')
		default:
			// Git C-quotes every byte outside its safe set as exactly three
			// octal digits.
			if value[i] < '0' || value[i] > '7' {
				return "", fmt.Errorf("unknown escape \\%c in quoted path", value[i])
			}
			if i+2 >= len(value)-1 {
				return "", errors.New("truncated octal escape in quoted path")
			}
			high, okHigh := octalDigit(value[i])
			mid, okMid := octalDigit(value[i+1])
			low, okLow := octalDigit(value[i+2])
			if !okHigh || !okMid || !okLow {
				return "", errors.New("invalid octal escape in quoted path")
			}
			builder.WriteByte(high<<6 | mid<<3 | low)
			i += 2
		}
	}
	return builder.String(), nil
}

// octalDigit decodes one octal digit.
func octalDigit(value byte) (byte, bool) {
	if value < '0' || value > '7' {
		return 0, false
	}
	return value - '0', true
}

// ── Durable triage record ───────────────────────────────────────────────────

const (
	riskTriageDirName    = "triage"
	riskSpecsDirName     = "specs"
	riskApprovalsDirName = "approvals"

	// RiskSpecVersion is the version of the deterministic spec artifact
	// content. A later content shape must bump it.
	RiskSpecVersion = 2
)

// ErrRiskTriageNotFound reports that no triage record exists for a change.
var ErrRiskTriageNotFound = errors.New("risk triage: record not found")

// AcceptedApproval is one approval that passed every binding check for the
// current artifact and policy.
type AcceptedApproval struct {
	ApprovalID     string           `json:"approval_id"`
	Actor          string           `json:"actor"`
	Decision       ApprovalDecision `json:"decision"`
	Channel        string           `json:"channel,omitempty"`
	ArtifactDigest string           `json:"artifact_digest,omitempty"`
	ApprovedHead   string           `json:"approved_head,omitempty"`
	PolicyDigest   string           `json:"policy_digest,omitempty"`
	SpecHash       string           `json:"spec_hash,omitempty"`
	Nonce          string           `json:"nonce,omitempty"`
	At             time.Time        `json:"at"`
}

// RiskTriageRecord is the durable triage state of one change.
//
// It sits beside the change document under the artifact root rather than in a
// new database. The change record keeps the authoritative lifecycle state and
// the enforceable tier; the triage record keeps the inputs and digests the
// approval must bind.
type RiskTriageRecord struct {
	ChangeID         string `json:"change_id"`
	WorkType         string `json:"work_type,omitempty"`
	Scope            string `json:"scope,omitempty"`
	Environment      string `json:"environment,omitempty"`
	DeploymentTarget string `json:"deployment_target,omitempty"`
	// SourceKind, SourceID, Requester and InputDigest are the intake
	// provenance the deterministic spec is derived from. They are recorded so
	// the post-gate evaluation can derive a spec artifact without the original
	// intake request.
	SourceKind  string `json:"source_kind,omitempty"`
	SourceID    string `json:"source_id,omitempty"`
	Requester   string `json:"requester,omitempty"`
	InputDigest string `json:"input_digest,omitempty"`
	// VerificationProfile is the configured profile the run executes.
	VerificationProfile string `json:"verification_profile,omitempty"`

	PolicyName       string     `json:"policy_name,omitempty"`
	PolicyDigest     string     `json:"policy_digest,omitempty"`
	Policy           RiskPolicy `json:"policy"`
	PolicyFailClosed string     `json:"policy_fail_closed,omitempty"`

	Provisional RiskDecision `json:"provisional"`
	// Enforced is set once by the post-gate evaluation and is never lowered.
	Enforced *RiskDecision `json:"enforced,omitempty"`

	SpecVersion int    `json:"spec_version,omitempty"`
	SpecDigest  string `json:"spec_digest,omitempty"`

	ArtifactDigest string `json:"artifact_digest,omitempty"`
	Head           string `json:"head,omitempty"`
	// CapturedHead is the sandbox head the run manifest recorded, preserved as
	// evidence once Host marks the review target. Head becomes the host-side
	// commit that was actually pushed to the provider, so approval, CI and
	// merge bind to a commit the provider can see rather than a sandbox-only
	// commit.
	CapturedHead string `json:"captured_head,omitempty"`
	// PublishedRevision is the operator revision whose publication set Head.
	// A new revision publishes a new review target and legitimately moves the
	// captured head; the same revision may only ever converge.
	PublishedRevision string   `json:"published_revision,omitempty"`
	ChangedPaths      []string `json:"changed_paths,omitempty"`

	AcceptedApprovals []AcceptedApproval `json:"accepted_approvals,omitempty"`
	AutoApproved      bool               `json:"auto_approved,omitempty"`

	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// snapshot returns the resolved policy the record stored at triage.
func (r RiskTriageRecord) snapshot() RiskPolicySnapshot {
	return RiskPolicySnapshot{
		Name:             r.PolicyName,
		Digest:           r.PolicyDigest,
		Policy:           r.Policy,
		FailClosedReason: r.PolicyFailClosed,
	}
}

// RiskTriageStore persists triage records under
// <artifact-root>/changes/triage/<change-id>.json.
type RiskTriageStore struct {
	root string
}

// NewRiskTriageStore returns a triage store rooted at an artifact root.
func NewRiskTriageStore(artifactRoot string) (*RiskTriageStore, error) {
	root, err := riskTriageStoreRoot(artifactRoot)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return nil, fmt.Errorf("risk triage store: create %s: %w", root, err)
	}
	return &RiskTriageStore{root: root}, nil
}

// riskTriageStoreRoot resolves the triage directory without creating it, so a
// read-only surface never writes to the artifact root.
func riskTriageStoreRoot(artifactRoot string) (string, error) {
	if strings.TrimSpace(artifactRoot) == "" {
		return "", errors.New("risk triage store: artifact root is required")
	}
	abs, err := filepath.Abs(artifactRoot)
	if err != nil {
		return "", fmt.Errorf("risk triage store: resolve root %q: %w", artifactRoot, err)
	}
	return filepath.Join(abs, ChangeDirName, riskTriageDirName), nil
}

// newRiskTriageReader returns a read-only triage store that creates nothing.
func newRiskTriageReader(artifactRoot string) (*RiskTriageStore, error) {
	root, err := riskTriageStoreRoot(artifactRoot)
	if err != nil {
		return nil, err
	}
	return &RiskTriageStore{root: root}, nil
}

func (s *RiskTriageStore) pathFor(changeID string) (string, error) {
	if err := validateLifecyclePathSegment("change id", changeID); err != nil {
		return "", err
	}
	return filepath.Join(s.root, changeID+".json"), nil
}

// Save writes the triage record atomically with owner-only permissions.
func (s *RiskTriageStore) Save(record RiskTriageRecord) error {
	if s == nil {
		return errors.New("risk triage store: store is required")
	}
	if err := validateLifecyclePathSegment("change id", record.ChangeID); err != nil {
		return err
	}
	data, err := json.MarshalIndent(record, "", "  ")
	if err != nil {
		return fmt.Errorf("risk triage store: encode change %s: %w", record.ChangeID, err)
	}
	path, err := s.pathFor(record.ChangeID)
	if err != nil {
		return err
	}
	return writeOwnerOnlyAtomic(path, data)
}

// Load reads one triage record.
func (s *RiskTriageStore) Load(changeID string) (RiskTriageRecord, error) {
	if s == nil {
		return RiskTriageRecord{}, errors.New("risk triage store: store is required")
	}
	path, err := s.pathFor(changeID)
	if err != nil {
		return RiskTriageRecord{}, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return RiskTriageRecord{}, ErrRiskTriageNotFound
		}
		return RiskTriageRecord{}, fmt.Errorf("risk triage store: read change %s: %w", changeID, err)
	}
	var record RiskTriageRecord
	if err := json.Unmarshal(data, &record); err != nil {
		return RiskTriageRecord{}, fmt.Errorf("risk triage store: decode change %s: %w", changeID, err)
	}
	return record, nil
}

// RecordPublishedHead binds the triage record to the host-side commit that was
// pushed to the provider. The captured sandbox head is preserved as evidence
// and the record's Head becomes the review target every later stage (approval,
// CI, status, merge) binds to.
//
// It is idempotent for the same pair and fails closed on a moved review target
// or a different artifact: a publication can never silently rebind an existing
// approval.
func (s *RiskTriageStore) RecordPublishedHead(changeID, revision, capturedHead, publishedHead, artifactDigest string, now time.Time) (RiskTriageRecord, error) {
	record, err := s.Load(changeID)
	if err != nil {
		return RiskTriageRecord{}, err
	}
	revision = strings.TrimSpace(revision)
	capturedHead = strings.TrimSpace(capturedHead)
	publishedHead = strings.TrimSpace(publishedHead)
	artifactDigest = strings.TrimSpace(artifactDigest)
	if revision == "" || capturedHead == "" || publishedHead == "" {
		return RiskTriageRecord{}, errors.New("risk triage store: revision, captured head and published head are required")
	}
	if !lifecycleDigestPattern.MatchString(artifactDigest) {
		return RiskTriageRecord{}, errors.New("risk triage store: a sha256 artifact digest is required")
	}
	sameRevision := record.PublishedRevision == "" || record.PublishedRevision == revision
	if sameRevision {
		// One revision is one review target: it may converge on the same
		// published head, but it may never silently move to another artifact or
		// captured head.
		originalCaptured := firstNonEmptyTrimmed(record.CapturedHead, record.Head)
		if originalCaptured == "" || originalCaptured != capturedHead {
			return RiskTriageRecord{}, fmt.Errorf("risk triage store: the captured head %q is not the recorded %q", capturedHead, originalCaptured)
		}
		if record.ArtifactDigest != "" && record.ArtifactDigest != artifactDigest {
			return RiskTriageRecord{}, errors.New("risk triage store: the captured artifact digest changed")
		}
		if record.Head != "" && record.Head != capturedHead && record.Head != publishedHead {
			return RiskTriageRecord{}, errors.New("risk triage store: the review target already moved")
		}
		record.CapturedHead = originalCaptured
	} else {
		// A new operator revision is a new review target: it carries its own
		// captured head and artifact, and any approval bound to the old one is
		// revalidated (and dropped as stale) before it can authorize anything.
		record.CapturedHead = capturedHead
	}
	record.Head = publishedHead
	record.PublishedRevision = revision
	record.ArtifactDigest = artifactDigest
	if now.IsZero() {
		now = time.Now().UTC()
	}
	record.UpdatedAt = now.UTC()
	if err := s.Save(record); err != nil {
		return RiskTriageRecord{}, err
	}
	return record, nil
}

// ReadRiskTriage reads a change's triage record from an artifact root. It is
// the read-only surface the CLI uses.
func ReadRiskTriage(artifactRoot, changeID string) (RiskTriageRecord, error) {
	store, err := newRiskTriageReader(artifactRoot)
	if err != nil {
		return RiskTriageRecord{}, err
	}
	return store.Load(changeID)
}

// ── Versioned spec artifact ─────────────────────────────────────────────────

// RiskSpecArtifact is the deterministic, versioned specification triage writes
// for feature and high-risk work. Every field comes from the work item, the
// resolved policy or the verification profile; no model judgment contributes.
type RiskSpecArtifact struct {
	Version             int      `json:"version"`
	ChangeID            string   `json:"change_id"`
	WorkType            string   `json:"work_type"`
	SourceKind          string   `json:"source_kind,omitempty"`
	SourceID            string   `json:"source_id,omitempty"`
	Requester           string   `json:"requester,omitempty"`
	InputDigest         string   `json:"input_digest,omitempty"`
	VerificationProfile string   `json:"verification_profile,omitempty"`
	PolicyName          string   `json:"policy_name"`
	PolicyDigest        string   `json:"policy_digest"`
	ProvisionalTier     RiskTier `json:"provisional_tier"`
	// PostGate marks a spec the post-gate evaluation generated because the
	// enforced tier newly required one. EnforcedTier is the tier that required
	// it; both are empty on an intake spec.
	PostGate           bool      `json:"post_gate,omitempty"`
	EnforcedTier       RiskTier  `json:"enforced_tier,omitempty"`
	AcceptanceCriteria []string  `json:"acceptance_criteria"`
	CreatedAt          time.Time `json:"created_at"`
}

// Marshal returns the canonical bytes of the spec artifact.
func (s RiskSpecArtifact) Marshal() ([]byte, error) {
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("risk spec: encode: %w", err)
	}
	return data, nil
}

// Digest returns the content digest the approval binds.
func (s RiskSpecArtifact) Digest() (string, error) {
	data, err := s.Marshal()
	if err != nil {
		return "", err
	}
	return digestOfBytes(data), nil
}

// buildRiskSpec derives the versioned spec from the work item, the policy and
// the verification profile.
func buildRiskSpec(cfg Config, in LifecycleIntakeRequest, snapshot RiskPolicySnapshot, decision RiskDecision, version int, now time.Time) RiskSpecArtifact {
	profileName := strings.TrimSpace(in.VerificationProfile)
	criteria := []string{
		fmt.Sprintf("The captured patch changes only paths allowed by risk policy %q docs and test allowlists; every other path requires at least one provider-verified human approval.", snapshot.Name),
		"The enforceable risk tier is recomputed from the captured patch after the deterministic gates and recorded on the change.",
		fmt.Sprintf("The change needs %d provider-verified human approval(s) for the %s tier, each bound to the artifact digest, spec hash, approved head and policy digest.", decision.RequiredApprovals, decision.Tier),
		"No merge or deploy occurs unless every mandatory gate passed, the approval is current, and the policy permits the action.",
	}
	if profile, ok := cfg.VerificationProfiles().Profiles[profileName]; ok && profileName != "" {
		ids := make([]string, 0, len(profile.Steps))
		for _, step := range profile.Steps {
			if strings.TrimSpace(step.ID) != "" {
				ids = append(ids, strings.TrimSpace(step.ID))
			}
		}
		if len(ids) == 0 {
			criteria = append([]string{fmt.Sprintf("Every mandatory gate in verification profile %q passes.", profileName)}, criteria...)
		} else {
			criteria = append([]string{fmt.Sprintf("Every mandatory gate in verification profile %q passes: %s.", profileName, strings.Join(ids, ", "))}, criteria...)
		}
	} else {
		criteria = append([]string{fmt.Sprintf("The configured verification profile %q exists in operator configuration and every mandatory gate in it passes.", profileName)}, criteria...)
	}
	sort.Strings(criteria)
	return RiskSpecArtifact{
		Version:             version,
		ChangeID:            strings.TrimSpace(in.ChangeID),
		WorkType:            strings.TrimSpace(in.WorkType),
		SourceKind:          strings.TrimSpace(in.Source.Kind),
		SourceID:            strings.TrimSpace(in.Source.ID),
		Requester:           strings.TrimSpace(in.Source.Requester),
		InputDigest:         strings.TrimSpace(in.InputDigest),
		VerificationProfile: profileName,
		PolicyName:          snapshot.Name,
		PolicyDigest:        snapshot.Digest,
		ProvisionalTier:     decision.Tier,
		AcceptanceCriteria:  criteria,
		CreatedAt:           now.UTC(),
	}
}

// buildPostGateRiskSpec derives the deterministic spec artifact the enforceable
// tier may newly require when intake did not write one (a maintenance change
// whose captured patch touches an always-human path, for example).
//
// Every input is durable: the triage record and the enforced decision. It
// deliberately carries no wall-clock value beyond the recorded triage time, so
// a retried activity derives the same digest instead of minting a new version.
func buildPostGateRiskSpec(record RiskTriageRecord, decision RiskDecision, version int) RiskSpecArtifact {
	criteria := []string{
		fmt.Sprintf("The captured patch (digest %s) is the only changed-path evidence; the enforceable %s tier was computed from it after the deterministic gates.", record.ArtifactDigest, decision.Tier),
		fmt.Sprintf("The change needs %d provider-verified human approval(s) for the %s tier, each bound to artifact digest %s, approved head %s, this spec digest and policy digest %s.", decision.RequiredApprovals, decision.Tier, record.ArtifactDigest, record.Head, record.PolicyDigest),
		fmt.Sprintf("Every changed path is recorded under risk policy %q and no merge or deploy occurs unless every mandatory gate passed and the approval is current.", record.PolicyName),
	}
	sort.Strings(criteria)
	createdAt := record.CreatedAt
	if !createdAt.IsZero() {
		createdAt = createdAt.UTC()
	}
	return RiskSpecArtifact{
		Version:             version,
		ChangeID:            strings.TrimSpace(record.ChangeID),
		WorkType:            strings.TrimSpace(record.WorkType),
		SourceKind:          strings.TrimSpace(record.SourceKind),
		SourceID:            strings.TrimSpace(record.SourceID),
		Requester:           strings.TrimSpace(record.Requester),
		InputDigest:         strings.TrimSpace(record.InputDigest),
		VerificationProfile: strings.TrimSpace(record.VerificationProfile),
		PolicyName:          strings.TrimSpace(record.PolicyName),
		PolicyDigest:        strings.TrimSpace(record.PolicyDigest),
		ProvisionalTier:     record.Provisional.Tier,
		PostGate:            true,
		EnforcedTier:        decision.Tier,
		AcceptanceCriteria:  criteria,
		CreatedAt:           createdAt,
	}
}

// ensurePostGateRiskSpec records the versioned spec artifact an enforced tier
// newly requires. It is idempotent: a retry derives the same digest and
// rewrites identical bytes, while a changed decision mints the next version.
// The caller persists the returned version and digest on the triage record.
func ensurePostGateRiskSpec(artifactRoot string, record *RiskTriageRecord, decision RiskDecision) error {
	if record == nil {
		return errors.New("risk spec: triage record is required")
	}
	version := record.SpecVersion
	if version < 1 {
		version = 1
	}
	spec := buildPostGateRiskSpec(*record, decision, version)
	digest, err := spec.Digest()
	if err != nil {
		return err
	}
	if record.SpecVersion > 0 && record.SpecDigest != "" && digest != record.SpecDigest {
		version = record.SpecVersion + 1
		spec = buildPostGateRiskSpec(*record, decision, version)
		digest, err = spec.Digest()
		if err != nil {
			return err
		}
	}
	path, err := riskSpecPath(artifactRoot, record.ChangeID, version, digest)
	if err != nil {
		return err
	}
	data, err := spec.Marshal()
	if err != nil {
		return err
	}
	if err := writeOwnerOnlyAtomic(path, data); err != nil {
		return fmt.Errorf("risk spec: write post-gate version %d: %w", version, err)
	}
	record.SpecVersion = version
	record.SpecDigest = digest
	return nil
}

// riskSpecPath returns where one versioned spec artifact lives.
func riskSpecPath(artifactRoot, changeID string, version int, digest string) (string, error) {
	if err := validateLifecyclePathSegment("change id", changeID); err != nil {
		return "", err
	}
	if version < 1 {
		return "", fmt.Errorf("risk spec: version %d is not usable", version)
	}
	name := fmt.Sprintf("spec-v%d-%s.json", version, strings.TrimPrefix(digest, "sha256:"))
	return filepath.Join(artifactRoot, ChangeDirName, riskSpecsDirName, changeID, name), nil
}

// ── Triage entry ────────────────────────────────────────────────────────────

// PrepareRiskTriage resolves the policy, records the provisional decision and
// writes the versioned spec artifact when policy requires one. It is
// idempotent: a duplicate intake reuses the recorded spec and its digest.
func PrepareRiskTriage(cfg Config, in LifecycleIntakeRequest, now time.Time) (RiskTriageRecord, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	store, err := NewRiskTriageStore(cfg.Storage.DataDir)
	if err != nil {
		return RiskTriageRecord{}, err
	}
	snapshot := cfg.RiskPolicySnapshot(in.RiskPolicy)
	record := RiskTriageRecord{
		ChangeID:            strings.TrimSpace(in.ChangeID),
		WorkType:            strings.TrimSpace(in.WorkType),
		Scope:               strings.TrimSpace(in.Scope),
		Environment:         strings.TrimSpace(in.Environment),
		DeploymentTarget:    strings.TrimSpace(in.DeployTarget),
		SourceKind:          strings.TrimSpace(in.Source.Kind),
		SourceID:            strings.TrimSpace(in.Source.ID),
		Requester:           strings.TrimSpace(in.Source.Requester),
		InputDigest:         strings.TrimSpace(in.InputDigest),
		VerificationProfile: strings.TrimSpace(in.VerificationProfile),
		PolicyName:          snapshot.Name,
		PolicyDigest:        snapshot.Digest,
		Policy:              snapshot.Policy,
		PolicyFailClosed:    snapshot.FailClosedReason,
		Provisional:         snapshot.Provisional(in.WorkType, in.Scope, in.Environment),
		CreatedAt:           now,
		UpdatedAt:           now,
	}
	existing, err := store.Load(record.ChangeID)
	switch {
	case err == nil:
		record.CreatedAt = existing.CreatedAt
		record.SpecVersion = existing.SpecVersion
		record.SpecDigest = existing.SpecDigest
		record.Enforced = existing.Enforced
		record.ArtifactDigest = existing.ArtifactDigest
		record.Head = existing.Head
		record.CapturedHead = existing.CapturedHead
		record.PublishedRevision = existing.PublishedRevision
		record.ChangedPaths = existing.ChangedPaths
		record.AcceptedApprovals = existing.AcceptedApprovals
		record.AutoApproved = existing.AutoApproved
	case errors.Is(err, ErrRiskTriageNotFound):
	default:
		return RiskTriageRecord{}, err
	}
	if record.Provisional.RequiresSpec {
		version := 1
		createdAt := now
		if record.SpecVersion > 0 {
			version = record.SpecVersion
			if !record.CreatedAt.IsZero() {
				createdAt = record.CreatedAt
			}
		}
		spec := buildRiskSpec(cfg, in, snapshot, record.Provisional, version, createdAt)
		digest, err := spec.Digest()
		if err != nil {
			return RiskTriageRecord{}, err
		}
		if digest != record.SpecDigest {
			version = record.SpecVersion + 1
			spec = buildRiskSpec(cfg, in, snapshot, record.Provisional, version, now)
			digest, err = spec.Digest()
			if err != nil {
				return RiskTriageRecord{}, err
			}
			path, err := riskSpecPath(cfg.Storage.DataDir, record.ChangeID, version, digest)
			if err != nil {
				return RiskTriageRecord{}, err
			}
			data, err := spec.Marshal()
			if err != nil {
				return RiskTriageRecord{}, err
			}
			if err := writeOwnerOnlyAtomic(path, data); err != nil {
				return RiskTriageRecord{}, fmt.Errorf("risk spec: write version %d: %w", version, err)
			}
		}
		record.SpecVersion = version
		record.SpecDigest = digest
	}
	if err := store.Save(record); err != nil {
		return RiskTriageRecord{}, err
	}
	return record, nil
}

// RecordTriage records the provisional tier and work type on the pre-activation
// lifecycle record. It is a no-op for an active or terminal change, so a
// duplicate intake cannot move a running change back to its triage tier.
func (s *ChangeStore) RecordTriage(changeID, workType string, tier RiskTier, now time.Time) (Change, error) {
	return s.updateLifecycle(changeID, now, func(lifecycle *ChangeLifecycle) error {
		if !lifecycle.State.PreActivation() {
			return nil
		}
		if trimmed := strings.TrimSpace(workType); trimmed != "" {
			lifecycle.WorkType = trimmed
		}
		if tier.Valid() {
			lifecycle.RiskTier = string(tier)
		}
		return nil
	})
}

// RecordEnforcedRiskTier records the post-gate tier on the lifecycle record.
// The enforced tier is authoritative from here on; a later triage replay must
// not lower it.
func (s *ChangeStore) RecordEnforcedRiskTier(changeID string, tier RiskTier, now time.Time) (Change, error) {
	if !tier.Valid() {
		return Change{}, fmt.Errorf("risk: enforced tier %q is not usable", tier)
	}
	return s.updateLifecycle(changeID, now, func(lifecycle *ChangeLifecycle) error {
		lifecycle.RiskTier = string(tier)
		return nil
	})
}

// writeOwnerOnlyAtomic publishes complete bytes atomically with owner-only
// permissions, so a reader never sees a truncated triage or approval record.
func writeOwnerOnlyAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	dirHandle, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer dirHandle.Close()
	return dirHandle.Sync()
}

// digestOfBytes returns the content digest used for specs and patches.
func digestOfBytes(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// riskPolicyDigest hashes the canonical JSON of the normalized policy.
func riskPolicyDigest(policy RiskPolicy) (string, error) {
	data, err := json.Marshal(policy)
	if err != nil {
		return "", fmt.Errorf("risk policy: encode for digest: %w", err)
	}
	return digestOfBytes(data), nil
}

// ── Lifecycle activity: post-gate evaluation ────────────────────────────────

// LifecyclePolicyActor attributes transitions the policy makes without a human
// decision. It is deliberately not an identity.Actor: an auto-approval is
// never a human approval.
const LifecyclePolicyActor = "system:risk-policy"

// LifecycleRiskInput asks for the enforceable tier of one finished run.
type LifecycleRiskInput struct {
	ChangeID string `json:"change_id"`
	RunID    string `json:"run_id"`
}

// LifecycleRiskOutput is the recorded enforceable decision.
type LifecycleRiskOutput struct {
	Decision       RiskDecision `json:"decision"`
	ArtifactDigest string       `json:"artifact_digest,omitempty"`
	Head           string       `json:"head,omitempty"`
	SpecDigest     string       `json:"spec_digest,omitempty"`
	PolicyName     string       `json:"policy_name,omitempty"`
	PolicyDigest   string       `json:"policy_digest,omitempty"`
	ChangedPaths   []string     `json:"changed_paths,omitempty"`
}

// EvaluateChangeRisk reads the captured patch and the verification result from
// the child run's durable artifacts, computes the enforceable tier, and records
// it on the triage record and the change. It never trusts an agent claim or a
// work-item field for the changed paths.
func (a *ChangeLifecycleActivities) EvaluateChangeRisk(_ context.Context, in LifecycleRiskInput) (LifecycleRiskOutput, error) {
	output := LifecycleRiskOutput{}
	if strings.TrimSpace(in.ChangeID) == "" {
		return output, errors.New("lifecycle risk: change id is required")
	}
	if strings.TrimSpace(in.RunID) == "" {
		return output, errors.New("lifecycle risk: run id is required")
	}
	change, err := a.loadChange(in.ChangeID)
	if err != nil {
		return output, err
	}
	triageStore, err := NewRiskTriageStore(a.artifacts.Root())
	if err != nil {
		return output, err
	}
	now := time.Now().UTC()
	record, err := triageStore.Load(in.ChangeID)
	switch {
	case err == nil:
	case errors.Is(err, ErrRiskTriageNotFound):
		record = RiskTriageRecord{
			ChangeID:         in.ChangeID,
			WorkType:         change.Lifecycle.WorkType,
			Scope:            change.Scope,
			PolicyFailClosed: "the durable risk triage record is missing",
			CreatedAt:        now,
			UpdatedAt:        now,
		}
	default:
		return output, err
	}
	snapshot := record.snapshot()
	record.WorkType = firstNonEmptyTrimmed(record.WorkType, change.Lifecycle.WorkType)
	record.Provisional = snapshot.Provisional(record.WorkType, record.Scope, record.Environment)

	finish := func(decision RiskDecision, artifactDigest, head string, paths []string) (LifecycleRiskOutput, error) {
		record.Enforced = &decision
		record.ArtifactDigest = artifactDigest
		record.Head = head
		record.ChangedPaths = paths
		record.UpdatedAt = time.Now().UTC()
		if err := triageStore.Save(record); err != nil {
			return output, err
		}
		if _, err := a.changes.RecordEnforcedRiskTier(in.ChangeID, decision.Tier, record.UpdatedAt); err != nil {
			return output, err
		}
		output.Decision = decision
		output.ArtifactDigest = artifactDigest
		output.Head = head
		output.SpecDigest = record.SpecDigest
		output.PolicyName = record.PolicyName
		output.PolicyDigest = record.PolicyDigest
		output.ChangedPaths = paths
		return output, nil
	}

	manifest, err := ReadManifest(a.artifacts, in.RunID)
	if err != nil {
		decision := snapshot.decide(RiskTierHumanApproval, record.Scope, record.Provisional.RequiresSpec, true, true,
			"the captured run manifest is unavailable: "+a.redactReason(err.Error()), nil)
		return finish(decision, "", "", nil)
	}
	if manifest.FactoryResult != StateSucceeded {
		decision := snapshot.decide(RiskTierHumanApproval, record.Scope, record.Provisional.RequiresSpec, true, true,
			fmt.Sprintf("the captured run ended as %s", manifest.FactoryResult), nil)
		return finish(decision, "", manifest.ResultingSHA, nil)
	}
	if manifest.VerificationResult != OutcomeSuccess {
		decision := snapshot.decide(RiskTierHumanApproval, record.Scope, record.Provisional.RequiresSpec, true, true,
			"deterministic verification did not pass", nil)
		return finish(decision, "", manifest.ResultingSHA, nil)
	}
	patchPath := strings.TrimSpace(manifest.Patch)
	if patchPath == "" {
		patchPath = ArtifactPatch
	}
	patch, err := ReadArtifact(a.artifacts, in.RunID, patchPath)
	if err != nil {
		decision := snapshot.decide(RiskTierHumanApproval, record.Scope, record.Provisional.RequiresSpec, true, true,
			"the captured patch artifact is unreadable: "+a.redactReason(err.Error()), nil)
		return finish(decision, "", manifest.ResultingSHA, nil)
	}
	paths, err := ParsePatchPaths(patch)
	if err != nil {
		decision := snapshot.decide(RiskTierHumanApproval, record.Scope, record.Provisional.RequiresSpec, true, true,
			"the captured patch could not be parsed: "+a.redactReason(err.Error()), nil)
		return finish(decision, digestOfBytes(patch), manifest.ResultingSHA, nil)
	}
	head := strings.TrimSpace(manifest.ResultingSHA)
	if head == "" {
		decision := snapshot.decide(RiskTierHumanApproval, record.Scope, record.Provisional.RequiresSpec, true, true,
			"the captured run manifest does not record the approved head", nil)
		return finish(decision, digestOfBytes(patch), "", paths)
	}
	decision := EvaluateRisk(snapshot, RiskFacts{
		WorkType:              record.WorkType,
		Scope:                 record.Scope,
		Environment:           record.Environment,
		VerificationSucceeded: true,
		ChangedPaths:          paths,
	})
	if decision.RequiresSpec && strings.TrimSpace(record.SpecDigest) == "" {
		switch {
		case decision.FailClosed:
			// A fail-closed decision is never approvable, so minting a spec for
			// it would only add misleading evidence.
		case record.Provisional.RequiresSpec:
			// Intake was required to write the spec and did not. That is an
			// inconsistent record, not a newly enforced requirement: fail closed
			// rather than inventing the artifact an approval was meant to bind.
			decision = snapshot.decide(higherRiskTier(decision.Tier, RiskTierHumanApproval), record.Scope, true, true, true,
				"risk policy requires a versioned spec artifact but none is recorded", decision.Evidence)
		default:
			// The enforceable tier newly requires a spec that intake was not
			// required to write (a low-risk work type whose captured patch
			// touched an always-human class, for example). Derive the
			// deterministic post-gate artifact now so the approval can bind a
			// real digest; without it every approval would be refused and the
			// change could never be approved.
			if err := ensurePostGateRiskSpec(a.artifacts.Root(), &record, decision); err != nil {
				return output, err
			}
		}
	}
	return finish(decision, digestOfBytes(patch), head, paths)
}

func firstNonEmptyTrimmed(values ...string) string {
	for _, value := range values {
		if trimmed := strings.TrimSpace(value); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

// ── Current operator policy resolution ──────────────────────────────────────

// operatorPolicyRegistry holds the resolved policies of the operator
// configuration in force in this process, keyed by the canonical artifact
// root. Config.Validate installs it at startup; tests install it explicitly.
//
// Workflow code cannot read configuration and the triage record is a snapshot,
// so a decision activity re-resolves the named policy here. A policy edited and
// the worker restarted produces a different digest, which is how a change that
// was triaged under the old policy is detected before its approval is applied.
var operatorPolicyRegistry sync.Map

// operatorPolicySet is the immutable policy resolution captured at validation.
type operatorPolicySet struct {
	policies map[string]RiskPolicySnapshot
}

// registerOperatorRiskPolicies captures the current policy resolution for a
// configuration's artifact root. Re-registering the same root replaces the
// captured set, which is exactly what a reloaded worker configuration does.
func registerOperatorRiskPolicies(cfg Config) {
	root := strings.TrimSpace(cfg.Storage.DataDir)
	if root == "" {
		return
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return
	}
	policies := make(map[string]RiskPolicySnapshot, len(cfg.Policies))
	for name := range cfg.Policies {
		policies[name] = cfg.RiskPolicySnapshot(name)
	}
	operatorPolicyRegistry.Store(abs, operatorPolicySet{policies: policies})
}

// currentOperatorRiskPolicy re-resolves one named policy for an artifact root.
func currentOperatorRiskPolicy(artifactRoot, name string) (RiskPolicySnapshot, bool) {
	abs, err := filepath.Abs(artifactRoot)
	if err != nil {
		return RiskPolicySnapshot{}, false
	}
	value, ok := operatorPolicyRegistry.Load(abs)
	if !ok {
		return RiskPolicySnapshot{}, false
	}
	set, ok := value.(operatorPolicySet)
	if !ok {
		return RiskPolicySnapshot{}, false
	}
	snapshot, ok := set.policies[strings.TrimSpace(name)]
	return snapshot, ok
}

// policyChangeProblem reports why the operator policy that is currently in
// force no longer matches the policy snapshot the change was triaged under, or
// an empty string when it still matches. An unresolvable policy fails closed:
// an approval must never outlive the rules it was granted under.
func policyChangeProblem(artifactRoot string, triage RiskTriageRecord) string {
	name := strings.TrimSpace(triage.PolicyName)
	current, ok := currentOperatorRiskPolicy(artifactRoot, name)
	if !ok {
		if name == "" {
			return "no operator risk policy is recorded for this change; the decision cannot bind to a policy"
		}
		return fmt.Sprintf("operator risk policy %q can no longer be resolved from the current configuration", name)
	}
	if reason := current.failClosedReason(); reason != "" {
		return fmt.Sprintf("operator risk policy %q is not usable: %s", name, reason)
	}
	if strings.TrimSpace(triage.PolicyDigest) == "" {
		return "the triage record does not bind a policy digest; the decision cannot be bound"
	}
	if current.Digest != triage.PolicyDigest {
		return fmt.Sprintf("operator risk policy %q changed after intake (intake digest %s, current digest %s); the approval is refused", name, triage.PolicyDigest, current.Digest)
	}
	return ""
}
