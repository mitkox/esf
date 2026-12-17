package factory

// OrderV2Profile is the versioned, credential-free operator profile that
// supplies the operator decisions OrderPolicy does not carry for V2: pinned
// repository bases and path roots, interfaces, check families, people and role
// seats, capability owner, limits, budget, risk, and the pinned programs for
// planning/feedback, qualification and the guest-side trial browser/client.
//
// The profile is the sole source of truth for V2 program pins. Legacy
// OrderRuntime.Builder/Installer/Verifier pins are accepted only as a migration
// mirror of the profile pins: if present they must equal the profile path and
// digest exactly.

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/mitkox/esf/internal/evidence"
	"github.com/mitkox/esf/internal/forge"
	"github.com/mitkox/esf/internal/sandbox"
	"github.com/mitkox/esf/internal/secretfile"
	"github.com/mitkox/esf/internal/spec"
)

const (
	// OrderV2ProfileSchema versions the credential-free V2 operator profile.
	OrderV2ProfileSchema = "esf/order/profile/v2"
	// OrderV2ProfileVersion is the supported schema version.
	OrderV2ProfileVersion = 1
	// OrderV2ProfileMaxBytes caps the profile document read into memory.
	OrderV2ProfileMaxBytes = 2 << 20
	// OrderV2TrialInstructionsMaxBytes caps the operator-approved trial.md
	// document. A missing, changed or oversized document blocks scope building.
	OrderV2TrialInstructionsMaxBytes = 1 << 20
)

// OrderV2ProgramPin is one pinned executable or operator-approved file.
type OrderV2ProgramPin struct {
	Path   string `json:"path"`
	Digest string `json:"digest"`
}

func (p OrderV2ProgramPin) pinnedProgram() error {
	if !strings.HasPrefix(p.Path, "/opt/") || path.Clean(p.Path) != p.Path || strings.ContainsAny(p.Path, "\x00\r\n") {
		return errors.New("program path must be a clean immutable /opt path")
	}
	if !evidenceDigestShapePattern.MatchString(p.Digest) {
		return errors.New("program digest must be sha256:<64 hex>")
	}
	return nil
}

func (p OrderV2ProgramPin) valid() bool { return p.pinnedProgram() == nil }

func (p OrderV2ProgramPin) program() OrderProgram {
	return OrderProgram{Path: p.Path, Digest: p.Digest}
}

// OrderV2ProfileRepository pins one enrolled repository and its approved read
// and write roots.
type OrderV2ProfileRepository struct {
	Base  string   `json:"base"`
	Read  []string `json:"read"`
	Write []string `json:"write"`
}

// OrderV2ProfileParameter mirrors spec.V2Parameter with a strict JSON shape.
type OrderV2ProfileParameter struct {
	Type      string   `json:"type"`
	Enum      []string `json:"enum,omitempty"`
	Min       *int64   `json:"min,omitempty"`
	Max       *int64   `json:"max,omitempty"`
	MaxLength int      `json:"max_length,omitempty"`
}

func (p OrderV2ProfileParameter) spec() spec.V2Parameter {
	return spec.V2Parameter{Type: p.Type, Enum: slices.Clone(p.Enum), Min: p.Min, Max: p.Max, MaxLength: p.MaxLength}
}

// OrderV2ProfileCheckFamily is one approved check family. Machine families
// carry a nonempty measure; manual families carry the reviewer role and rubric.
// Visible marks a family whose observation requires capture and sanitization.
type OrderV2ProfileCheckFamily struct {
	Description string                             `json:"description"`
	Measure     string                             `json:"measure,omitempty"`
	Parameters  map[string]OrderV2ProfileParameter `json:"parameters,omitempty"`
	Mandatory   bool                               `json:"mandatory"`
	Manual      bool                               `json:"manual,omitempty"`
	ManualRole  string                             `json:"manual_role,omitempty"`
	Rubric      string                             `json:"rubric,omitempty"`
	Visible     bool                               `json:"visible,omitempty"`
}

// OrderV2ProfilePerson is one eligible person and their roles.
type OrderV2ProfilePerson struct {
	Roles []string `json:"roles"`
}

// OrderV2ProfileLimits bounds one V2 order and per-effect cost.
type OrderV2ProfileLimits struct {
	Parallel           int   `json:"parallel"`
	MaxTasks           int   `json:"max_tasks"`
	MaxAttempts        int   `json:"max_attempts"`
	Repairs            int   `json:"repairs"`
	LifetimeSeconds    int   `json:"lifetime_seconds"`
	AttemptMicros      int64 `json:"attempt_micros"`
	VerificationMicros int64 `json:"verification_micros"`
	TrialMicros        int64 `json:"trial_micros"`
	MaxCostMicros      int64 `json:"max_cost_micros"`
	AttachmentBytes    int64 `json:"attachment_bytes"`
	AttachmentFiles    int   `json:"attachment_files"`
	PlanningMicros     int64 `json:"planning_micros,omitempty"`
}

// OrderV2ProfileBudget is the funding the approved scope may make available.
type OrderV2ProfileBudget struct {
	PlanningMicros     int64 `json:"planning_micros"`
	AttemptMicros      int64 `json:"attempt_micros"`
	VerificationMicros int64 `json:"verification_micros"`
	RepairMicros       int64 `json:"repair_micros"`
	TrialMicros        int64 `json:"trial_micros"`
	TotalMicros        int64 `json:"total_micros"`
}

// OrderV2ProfileRisk is the ordered risk ladder and its ceiling.
type OrderV2ProfileRisk struct {
	Tiers []string `json:"tiers"`
	Max   string   `json:"max"`
}

// OrderV2ProfilePrograms pins every program the coordinator and verification
// worker may run for V2 lifecycle and qualification work.
type OrderV2ProfilePrograms struct {
	Planning     OrderV2ProgramPin `json:"planning"`
	Feedback     OrderV2ProgramPin `json:"feedback"`
	Builder      OrderV2ProgramPin `json:"builder"`
	Installer    OrderV2ProgramPin `json:"installer"`
	Verifier     OrderV2ProgramPin `json:"verifier"`
	Observer     OrderV2ProgramPin `json:"observer"`
	Sanitizer    OrderV2ProgramPin `json:"sanitizer"`
	TrialClient  OrderV2ProgramPin `json:"trial_client"`
	TrialBrowser OrderV2ProgramPin `json:"trial_browser"`
}

func (p OrderV2ProfilePrograms) all() map[string]OrderV2ProgramPin {
	return map[string]OrderV2ProgramPin{
		"planning": p.Planning, "feedback": p.Feedback,
		"builder": p.Builder, "installer": p.Installer, "verifier": p.Verifier,
		"observer": p.Observer, "sanitizer": p.Sanitizer,
		"trial_client": p.TrialClient, "trial_browser": p.TrialBrowser,
	}
}

// OrderV2ProfileTrialVerification is the operator-approved trial verification
// contract. Every setting is mandatory and fail-closed.
type OrderV2ProfileTrialVerification struct {
	VerifyDigests      bool `json:"verify_digests"`
	RequireCleanup     bool `json:"require_cleanup"`
	RequireSignedUsage bool `json:"require_signed_usage"`
	MaxSessions        int  `json:"max_sessions"`
}

// OrderV2ProfileTrial is the operator-approved trial guest contract and the
// reviewer-bound trial assignment set.
type OrderV2ProfileTrial struct {
	Instructions   OrderV2ProgramPin                 `json:"instructions"`
	Template       string                            `json:"template"`
	TimeoutSeconds int                               `json:"timeout_seconds"`
	AllowOut       []string                          `json:"allow_out"`
	Immutable      []OrderV2ProgramPin               `json:"immutable"`
	Origin         string                            `json:"origin"`
	IdleSeconds    int                               `json:"idle_seconds"`
	MaxMinutes     int                               `json:"max_minutes"`
	AllowedInputs  []string                          `json:"allowed_inputs"`
	Fixtures       []string                          `json:"fixtures"`
	Assignments    []evidence.OrderV2TrialAssignment `json:"assignments"`
	Verification   OrderV2ProfileTrialVerification   `json:"verification"`
}

// OrderV2Profile is the complete versioned operator profile.
type OrderV2Profile struct {
	Schema          string                               `json:"schema"`
	Version         int                                  `json:"version"`
	Project         string                               `json:"project"`
	Repositories    map[string]OrderV2ProfileRepository  `json:"repositories"`
	Interfaces      map[string]string                    `json:"interfaces"`
	CheckFamilies   map[string]OrderV2ProfileCheckFamily `json:"check_families"`
	People          map[string]OrderV2ProfilePerson      `json:"people"`
	Roles           map[string]int                       `json:"roles"`
	CapabilityOwner string                               `json:"capability_owner"`
	Limits          OrderV2ProfileLimits                 `json:"limits"`
	Budget          OrderV2ProfileBudget                 `json:"budget"`
	Risk            OrderV2ProfileRisk                   `json:"risk"`
	Programs        OrderV2ProfilePrograms               `json:"programs"`
	Trial           OrderV2ProfileTrial                  `json:"trial"`
	RequiredFiles   []string                             `json:"required_files,omitempty"`

	// fileDigest binds the loaded profile to its exact file bytes. A profile
	// assembled programmatically (tests) falls back to its canonical digest.
	fileDigest string
}

// Digest returns the digest the scope and planning callers bind. For a loaded
// profile it is the digest of the exact approved file bytes.
func (p OrderV2Profile) Digest() string {
	if p.fileDigest != "" {
		return p.fileDigest
	}
	return digestOf(p)
}

// LoadOrderV2Profile reads one owner-only profile file with a bounded size,
// strict unknown-field refusal and structural validation.
func LoadOrderV2Profile(file string) (OrderV2Profile, error) {
	var profile OrderV2Profile
	if strings.TrimSpace(file) == "" {
		return profile, errors.New("V2 profile file is not configured")
	}
	raw, err := secretfile.Read(file, OrderV2ProfileMaxBytes)
	if err != nil {
		return profile, fmt.Errorf("V2 profile: %w", err)
	}
	if err = decodeOrder(raw, &profile); err != nil {
		return profile, fmt.Errorf("V2 profile: %w", err)
	}
	profile.fileDigest = digestOfBytes(raw)
	if err = profile.Validate(); err != nil {
		return OrderV2Profile{}, fmt.Errorf("V2 profile: %w", err)
	}
	return profile, nil
}

func v2ProfilePathSafe(root string) bool {
	return fs.ValidPath(root) && root != "." && !strings.ContainsAny(root, "\\\x00\r\n\t") && !strings.Contains("/"+root+"/", "/.git/")
}

func v2ProfileRootsSafe(roots []string) bool {
	seen := map[string]bool{}
	for _, root := range roots {
		if !v2ProfilePathSafe(root) || seen[root] {
			return false
		}
		seen[root] = true
	}
	return true
}

// Validate checks the profile entirely on its own. Policy consistency is
// checked separately by ValidateAgainstPolicy.
func (p OrderV2Profile) Validate() error {
	if p.Schema != OrderV2ProfileSchema {
		return errors.New("unknown profile schema")
	}
	if p.Version != OrderV2ProfileVersion {
		return errors.New("unsupported profile version")
	}
	if !orderName.MatchString(p.Project) {
		return errors.New("invalid profile project")
	}
	if len(p.Repositories) == 0 {
		return errors.New("profile enrolls no repository")
	}
	for _, name := range slices.Sorted(maps.Keys(p.Repositories)) {
		repo := p.Repositories[name]
		if !orderName.MatchString(name) {
			return fmt.Errorf("invalid profile repository %q", name)
		}
		if !pinnedOrderRevision.MatchString(repo.Base) {
			return fmt.Errorf("profile repository %q has no pinned base", name)
		}
		if len(repo.Read) == 0 || len(repo.Write) == 0 {
			return fmt.Errorf("profile repository %q needs read and write roots", name)
		}
		if !v2ProfileRootsSafe(repo.Read) || !v2ProfileRootsSafe(repo.Write) {
			return fmt.Errorf("profile repository %q has unsafe or repeated roots", name)
		}
	}
	if len(p.Interfaces) == 0 {
		return errors.New("profile declares no interface")
	}
	for name, version := range p.Interfaces {
		if !orderName.MatchString(name) || strings.TrimSpace(version) == "" || len(version) > 128 || strings.TrimSpace(version) != version {
			return fmt.Errorf("profile interface %q is invalid or unversioned", name)
		}
	}
	if len(p.CheckFamilies) == 0 {
		return errors.New("profile declares no check family")
	}
	mandatoryMachine := false
	for name, family := range p.CheckFamilies {
		if !orderName.MatchString(name) {
			return fmt.Errorf("profile check family %q is invalid", name)
		}
		if strings.TrimSpace(family.Description) == "" || len(family.Description) > 4096 {
			return fmt.Errorf("profile check family %q has no bounded description", name)
		}
		if family.Manual {
			if family.Visible {
				return fmt.Errorf("profile check family %q cannot be manual and visible", name)
			}
			if !orderName.MatchString(family.ManualRole) || strings.TrimSpace(family.Rubric) == "" || len(family.Rubric) > 4096 {
				return fmt.Errorf("profile manual check family %q needs a role and rubric", name)
			}
		} else {
			if family.ManualRole != "" || family.Rubric != "" {
				return fmt.Errorf("profile machine check family %q cannot declare manual role or rubric", name)
			}
			if strings.TrimSpace(family.Measure) == "" || len(family.Measure) > 4096 {
				return fmt.Errorf("profile machine check family %q needs a measure", name)
			}
		}
		if family.Mandatory && !family.Manual {
			mandatoryMachine = true
		}
		for param, def := range family.Parameters {
			if !orderName.MatchString(param) {
				return fmt.Errorf("profile check family %q has invalid parameter %q", name, param)
			}
			switch def.Type {
			case "string":
				if def.Min != nil || def.Max != nil {
					return fmt.Errorf("profile parameter %q has a numeric range", param)
				}
			case "integer", "number":
				if def.MaxLength != 0 {
					return fmt.Errorf("profile parameter %q has a text length", param)
				}
				if def.Min != nil && def.Max != nil && *def.Min > *def.Max {
					return fmt.Errorf("profile parameter %q has an inverted range", param)
				}
			case "boolean":
				if def.Enum != nil || def.Min != nil || def.Max != nil || def.MaxLength != 0 {
					return fmt.Errorf("profile parameter %q over-constrains a boolean", param)
				}
			default:
				return fmt.Errorf("profile parameter %q has unknown type %q", param, def.Type)
			}
			if def.Enum != nil && def.Type != "string" {
				return fmt.Errorf("profile parameter %q enumerates a non-string", param)
			}
		}
	}
	if !mandatoryMachine {
		return errors.New("profile needs a mandatory machine check family")
	}
	if len(p.People) == 0 {
		return errors.New("profile enrolls no people")
	}
	for person, value := range p.People {
		if !orderName.MatchString(person) || len(value.Roles) == 0 {
			return fmt.Errorf("profile person %q has no valid roles", person)
		}
		seenRoles := map[string]bool{}
		for _, role := range value.Roles {
			if !orderName.MatchString(role) || seenRoles[role] {
				return fmt.Errorf("profile person %q has an invalid or repeated role", person)
			}
			seenRoles[role] = true
		}
	}
	if len(p.Roles) == 0 {
		return errors.New("profile declares no decision role seats")
	}
	for role, seats := range p.Roles {
		if !orderName.MatchString(role) || seats < 1 || seats > len(p.People) {
			return fmt.Errorf("profile role %q has invalid seats", role)
		}
		eligible := 0
		for _, person := range p.People {
			if slices.Contains(person.Roles, role) {
				eligible++
			}
		}
		if eligible < seats {
			return fmt.Errorf("profile role %q needs %d eligible people", role, seats)
		}
	}
	if p.CapabilityOwner == "" {
		return errors.New("profile has no capability owner")
	}
	if owner, ok := p.People[p.CapabilityOwner]; !ok || len(owner.Roles) == 0 {
		return errors.New("profile capability owner is not an eligible person")
	}
	l := p.Limits
	if l.Parallel < 1 || l.Parallel > 32 || l.MaxTasks < 1 || l.MaxTasks > 1000 ||
		l.MaxAttempts < l.MaxTasks || l.MaxAttempts > 1000 || l.Repairs < 0 || l.Repairs > 10 ||
		l.LifetimeSeconds < 1 || l.LifetimeSeconds > 604800 ||
		l.AttemptMicros < 1 || l.VerificationMicros < 1 || l.TrialMicros < 0 || l.MaxCostMicros < 1 ||
		l.AttachmentBytes < 1 || l.AttachmentBytes > 1<<40 || l.AttachmentFiles < 1 || l.AttachmentFiles > 4096 {
		return errors.New("profile limits are unbounded or invalid")
	}
	for _, micros := range []int64{l.AttemptMicros, l.VerificationMicros, l.TrialMicros, l.MaxCostMicros, l.PlanningMicros} {
		if micros < 0 || micros > 1<<50 {
			return errors.New("profile limit exceeds the integer range")
		}
	}
	b := p.Budget
	if b.PlanningMicros < 1 || b.AttemptMicros < 1 || b.VerificationMicros < 1 ||
		b.RepairMicros < 0 || b.TrialMicros < 0 || b.TotalMicros < 1 {
		return errors.New("profile budget is unfunded or invalid")
	}
	if b.PlanningMicros+b.AttemptMicros+b.VerificationMicros+b.RepairMicros+b.TrialMicros > 1<<50 {
		return errors.New("profile budget exceeds the integer range")
	}
	if l.PlanningMicros > 0 && l.PlanningMicros > b.PlanningMicros {
		return errors.New("profile planning limit exceeds the planning budget")
	}
	if b.TotalMicros > l.MaxCostMicros {
		return errors.New("profile budget exceeds the order ceiling")
	}
	if len(p.Risk.Tiers) != len(riskTierOrder) || !slices.Equal(p.Risk.Tiers, []string{string(RiskTierLow), string(RiskTierHumanApproval), string(RiskTierHigh)}) {
		return errors.New("profile risk ladder does not name the known tiers in order")
	}
	if !RiskTier(p.Risk.Max).Valid() || !slices.Contains(p.Risk.Tiers, p.Risk.Max) {
		return errors.New("profile risk maximum is invalid")
	}
	for name, pin := range p.Programs.all() {
		if err := pin.pinnedProgram(); err != nil {
			return fmt.Errorf("profile %s program: %w", name, err)
		}
	}
	if err := p.ValidateTrialContract(); err != nil {
		return err
	}
	seenFiles := map[string]bool{}
	for _, name := range p.RequiredFiles {
		if !fs.ValidPath(name) || name == "." || strings.ContainsAny(name, "\\\x00\r\n\t") || seenFiles[name] {
			return fmt.Errorf("profile required file %q is invalid or repeated", name)
		}
		seenFiles[name] = true
	}
	// Verify the generated envelope is structurally valid as well (parameters,
	// roots, limits, budget and risk are all rechecked by the shared contract).
	if _, err := p.Envelope(); err != nil {
		return err
	}
	return nil
}

// ValidateTrialContract checks the operator-pinned trial.md and trial guest
// template contract, allowed inputs/fixtures, assignment set and verification
// settings.
func (p OrderV2Profile) ValidateTrialContract() error {
	t := p.Trial
	if t.Instructions.Path == "" || !filepath.IsAbs(t.Instructions.Path) || filepath.Clean(t.Instructions.Path) != t.Instructions.Path ||
		strings.ContainsAny(t.Instructions.Path, "\x00\r\n\t") {
		return errors.New("profile trial instructions need an absolute clean path")
	}
	if !evidenceDigestShapePattern.MatchString(t.Instructions.Digest) {
		return errors.New("profile trial instructions digest is not pinned")
	}
	if strings.TrimSpace(t.Template) == "" || len(t.Template) > 256 || strings.TrimSpace(t.Template) != t.Template ||
		strings.ContainsAny(t.Template, " \t\r\n\x00") {
		return errors.New("profile trial template is missing or invalid")
	}
	if t.TimeoutSeconds < 1 || t.TimeoutSeconds > 7200 {
		return errors.New("profile trial timeout is invalid")
	}
	if len(t.AllowOut) == 0 {
		return errors.New("profile trial guest needs an approved outbound allowlist")
	}
	for _, host := range t.AllowOut {
		if strings.TrimSpace(host) == "" || len(host) > 256 || strings.TrimSpace(host) != host || strings.ContainsAny(host, " \t\r\n\x00") {
			return errors.New("profile trial allowlist has an invalid destination")
		}
	}
	if len(t.Immutable) == 0 {
		return errors.New("profile trial template needs immutable pinned programs")
	}
	immutable := map[string]string{}
	for _, pin := range t.Immutable {
		if err := pin.pinnedProgram(); err != nil {
			return fmt.Errorf("profile trial immutable program: %w", err)
		}
		if prior, ok := immutable[pin.Path]; ok {
			if prior != pin.Digest {
				return errors.New("profile trial immutable program path repeats with another digest")
			}
			continue
		}
		immutable[pin.Path] = pin.Digest
	}
	for name, pin := range map[string]OrderV2ProgramPin{"trial_client": p.Programs.TrialClient, "trial_browser": p.Programs.TrialBrowser} {
		digest, ok := immutable[pin.Path]
		if !ok || digest != pin.Digest {
			return fmt.Errorf("profile trial template does not install the pinned %s", name)
		}
	}
	if strings.TrimSpace(t.Origin) == "" || len(t.Origin) > 512 || strings.TrimSpace(t.Origin) != t.Origin || strings.ContainsAny(t.Origin, "\x00\r\n\t") {
		return errors.New("profile trial origin is missing or invalid")
	}
	if t.IdleSeconds < 1 || t.IdleSeconds > t.TimeoutSeconds || t.IdleSeconds > 3600 {
		return errors.New("profile trial idle limit is invalid")
	}
	if t.MaxMinutes < 1 || t.MaxMinutes > 120 {
		return errors.New("profile trial session limit is invalid")
	}
	if len(t.AllowedInputs) == 0 || len(t.AllowedInputs) > 32 {
		return errors.New("profile trial needs one to thirty-two allowed inputs")
	}
	for _, input := range t.AllowedInputs {
		if !evidenceDigestShapePattern.MatchString(input) {
			return errors.New("profile trial allowed input is not a pinned digest")
		}
	}
	if len(t.Fixtures) == 0 || len(t.Fixtures) > 32 {
		return errors.New("profile trial needs one to thirty-two approved fixtures")
	}
	for _, fixture := range t.Fixtures {
		if strings.TrimSpace(fixture) == "" || len(fixture) > 256 || strings.TrimSpace(fixture) != fixture || strings.ContainsAny(fixture, "\x00\r\n\t") {
			return errors.New("profile trial fixture reference is invalid")
		}
	}
	if len(t.Assignments) == 0 || len(t.Assignments) > 16 {
		return errors.New("profile trial assigns no reviewer")
	}
	seenAssignments := map[string]bool{}
	seenReviewers := map[string]bool{}
	for _, assignment := range t.Assignments {
		if !orderName.MatchString(assignment.ID) || seenAssignments[assignment.ID] ||
			!orderName.MatchString(assignment.Reviewer) || seenReviewers[assignment.Reviewer] ||
			!orderName.MatchString(assignment.Role) {
			return errors.New("profile trial assignment is invalid or repeated")
		}
		person, ok := p.People[assignment.Reviewer]
		if !ok || !slices.Contains(person.Roles, assignment.Role) {
			return errors.New("profile trial assignment names an ineligible reviewer")
		}
		seenAssignments[assignment.ID] = true
		seenReviewers[assignment.Reviewer] = true
	}
	v := t.Verification
	if !v.VerifyDigests || !v.RequireCleanup || !v.RequireSignedUsage || v.MaxSessions < 1 || v.MaxSessions > 16 {
		return errors.New("profile trial verification settings are incomplete")
	}
	return nil
}

// TrialInstructions reads the operator-approved trial.md bytes, verifies the
// pinned digest and enforces the size bound.
func (p OrderV2Profile) TrialInstructions() ([]byte, error) {
	t := p.Trial.Instructions
	if t.Path == "" || !filepath.IsAbs(t.Path) || filepath.Clean(t.Path) != t.Path ||
		!evidenceDigestShapePattern.MatchString(t.Digest) {
		return nil, errors.New("trial instructions are not pinned")
	}
	before, err := os.Lstat(t.Path)
	if err != nil {
		return nil, fmt.Errorf("trial instructions unavailable: %w", err)
	}
	if !before.Mode().IsRegular() {
		return nil, errors.New("trial instructions must be a regular file")
	}
	if before.Size() <= 0 || before.Size() > OrderV2TrialInstructionsMaxBytes {
		return nil, errors.New("trial instructions are empty or oversized")
	}
	f, err := os.Open(t.Path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !os.SameFile(before, info) || !info.Mode().IsRegular() {
		return nil, errors.New("trial instructions changed while opening")
	}
	data, err := io.ReadAll(io.LimitReader(f, OrderV2TrialInstructionsMaxBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) == 0 || int64(len(data)) > OrderV2TrialInstructionsMaxBytes {
		return nil, errors.New("trial instructions are empty or oversized")
	}
	if digestOfBytes(data) != t.Digest {
		return nil, errors.New("trial instructions digest does not match the approved profile")
	}
	return data, nil
}

// ValidateAgainstPolicy checks every profile value that must agree with the
// operator policy, enrollment and legacy runtime pins. It never treats a
// legacy OrderRuntime pin as an independent source for V2.
func (p OrderV2Profile) ValidateAgainstPolicy(policy OrderPolicy, cfg Config) error {
	if err := p.Validate(); err != nil {
		return err
	}
	if p.Project != policy.Project {
		return errors.New("profile project differs from the operator policy")
	}
	if len(p.Repositories) != len(policy.Repositories) {
		return errors.New("profile repositories differ from the enrolled policy repositories")
	}
	for name, repo := range p.Repositories {
		pinned, ok := policy.Repositories[name]
		if !ok {
			return fmt.Errorf("profile repository %q is not enrolled in policy", name)
		}
		if pinned.Base != repo.Base || !pinnedOrderRevision.MatchString(pinned.Base) {
			return fmt.Errorf("profile repository %q base differs from the enrolled policy base", name)
		}
		if !slices.Contains(cfg.Orders.Repositories, pinned.Source) {
			return fmt.Errorf("profile repository %q source is not enrolled for orders", name)
		}
		if strings.HasPrefix(pinned.Source, "local:") {
			dir := strings.TrimPrefix(pinned.Source, "local:")
			if !filepath.IsAbs(dir) {
				return fmt.Errorf("profile repository %q has a non-absolute local source", name)
			}
			if resolved, err := filepath.EvalSymlinks(dir); err != nil || resolved != dir {
				return fmt.Errorf("profile repository %q local source is not canonical", name)
			}
			if !slices.Contains(cfg.Repositories.LocalPaths, dir) {
				return fmt.Errorf("profile repository %q local source is not registered", name)
			}
			if pinned.Slug != "" {
				host, err := forge.ProviderRepositoryHost(cfg.ForgeConnector.GitHub.APIBaseURL)
				if err != nil {
					return err
				}
				if _, err = forge.ResolveRepositoryIdentity(dir, pinned.Slug, host); err != nil {
					return fmt.Errorf("profile repository %q has an unverified provider mapping", name)
				}
			}
		} else {
			host, err := forge.ProviderRepositoryHost(cfg.ForgeConnector.GitHub.APIBaseURL)
			if err != nil {
				return err
			}
			if pinned.Slug == "" {
				return fmt.Errorf("profile repository %q has no verified provider mapping", name)
			}
			if _, err = forge.ResolveRepositoryIdentity(pinned.Source, pinned.Slug, host); err != nil {
				return fmt.Errorf("profile repository %q has an unverified provider mapping", name)
			}
		}
	}
	for family, ours := range p.CheckFamilies {
		var matches []spec.Check
		for name, check := range policy.Catalog.Checks {
			owner := check.Family
			if owner == "" {
				owner = name
			}
			if owner == family {
				matches = append(matches, check)
			}
		}
		if len(matches) != 1 {
			return fmt.Errorf("profile check family %q has %d policy catalog bindings", family, len(matches))
		}
		check := matches[0]
		if ours.Manual != (check.ManualRole != "") || ours.Mandatory != check.Mandatory ||
			ours.ManualRole != check.ManualRole || (ours.Manual && ours.Rubric != check.Rubric) || (!ours.Manual && ours.Rubric != "") {
			return fmt.Errorf("profile check family %q differs from the policy catalog", family)
		}
		if !ours.Manual {
			if strings.TrimSpace(check.Expected) == "" || strings.TrimSpace(check.Unit) == "" ||
				!evidenceDigestShapePattern.MatchString(check.FixtureDigest) ||
				check.ToolDigest != p.Programs.Verifier.Digest {
				return fmt.Errorf("profile check family %q is not pinned to its policy fixture and verifier", family)
			}
		}
	}
	for name, check := range policy.Catalog.Checks {
		if check.Family == "" {
			continue
		}
		if _, ok := p.CheckFamilies[check.Family]; !ok {
			return fmt.Errorf("policy catalog check %q names check family %q outside the profile", name, check.Family)
		}
	}
	// Legacy OrderRuntime pins may remain for V1/sample callers. For V2 they
	// are valid only as an exact mirror of the profile pins.
	for name, pair := range map[string]struct {
		legacy OrderProgram
		ours   OrderV2ProgramPin
	}{
		"builder":   {policy.Runtime.Builder, p.Programs.Builder},
		"installer": {policy.Runtime.Installer, p.Programs.Installer},
		"verifier":  {policy.Runtime.Verifier, p.Programs.Verifier},
	} {
		if pair.legacy.Path == "" && pair.legacy.Digest == "" {
			continue
		}
		if pair.legacy.Path != pair.ours.Path || pair.legacy.Digest != pair.ours.Digest {
			return fmt.Errorf("legacy OrderRuntime %s pin differs from the V2 profile pin", name)
		}
	}
	// Policy limits, planning allowance, risk ceiling and budget must bound the
	// profile. A profile can narrow the operator policy but never widen it.
	l, pl := p.Limits, policy.Limits
	if pl.LifetimeSeconds < 1 || pl.Parallel < 1 || pl.MaxAttempts < 1 || pl.Repairs < 0 ||
		pl.AttemptMicros < 1 || pl.VerificationMicros < 1 || pl.MaxCostMicros < 1 ||
		policy.PlanningMicros < 1 || policy.MaxPlans < 1 {
		return errors.New("operator policy limits or planning allowance are incomplete for V2")
	}
	if l.Parallel > pl.Parallel || l.MaxAttempts > pl.MaxAttempts || l.Repairs > pl.Repairs ||
		l.LifetimeSeconds > pl.LifetimeSeconds || l.AttemptMicros > pl.AttemptMicros ||
		l.VerificationMicros > pl.VerificationMicros || l.MaxCostMicros > pl.MaxCostMicros {
		return errors.New("profile limits exceed the operator policy")
	}
	if b := p.Budget; b.PlanningMicros > policy.PlanningMicros {
		return errors.New("profile planning budget exceeds the operator planning allowance")
	}
	if !policy.MaxRisk.Valid() || RiskTier(p.Risk.Max).Rank() > policy.MaxRisk.Rank() {
		return errors.New("profile risk ceiling exceeds the operator policy")
	}
	desk := &V2Desk{policy: policy}
	budget, err := desk.BudgetPolicy()
	if err != nil {
		return fmt.Errorf("operator V2 budget policy: %w", err)
	}
	if p.Budget.PlanningMicros > budget.Phases[V2PhasePlanning] ||
		p.Budget.AttemptMicros > budget.Phases[V2PhaseAttempt] ||
		p.Budget.VerificationMicros > budget.Phases[V2PhaseVerification] ||
		p.Budget.RepairMicros > budget.Phases[V2PhaseRepair] ||
		p.Budget.TrialMicros > budget.Phases[V2PhaseTrial] ||
		p.Budget.TotalMicros > budget.orderCeiling() {
		return errors.New("profile budget exceeds the operator phase ceilings")
	}
	if budget.MaxPlans > 0 && budget.MaxPlans < 1 {
		return errors.New("operator planning count is invalid")
	}
	// The policy's V2 Envelope checks can be built without discovery; the
	// discovery-bound validation happens before proposal compilation.
	env, err := p.Envelope()
	if err != nil {
		return err
	}
	if err = spec.ValidateV2Envelope(env); err != nil {
		return fmt.Errorf("profile envelope: %w", err)
	}
	return nil
}

// Envelope builds and seals the spec.V2Envelope from the profile. It runs the
// shared structural validation and returns the sealed envelope.
func (p OrderV2Profile) Envelope() (spec.V2Envelope, error) {
	env := spec.V2Envelope{
		Schema: spec.V2EnvelopeSchema, Project: p.Project,
		Repositories: map[string]spec.V2Repository{}, Interfaces: map[string]spec.V2Interface{},
		Checks: map[string]spec.V2CheckFamily{}, People: map[string]spec.V2Person{},
		Roles: map[string]int{}, CapabilityOwner: p.CapabilityOwner,
		Limits: spec.V2Limits{
			Parallel: p.Limits.Parallel, MaxTasks: p.Limits.MaxTasks,
			MaxAttempts: p.Limits.MaxAttempts, Repairs: p.Limits.Repairs,
			LifetimeSeconds: p.Limits.LifetimeSeconds,
			AttemptMicros:   p.Limits.AttemptMicros, VerificationMicros: p.Limits.VerificationMicros,
			TrialMicros: p.Limits.TrialMicros, MaxCostMicros: p.Limits.MaxCostMicros,
		},
		Budget: spec.V2Budget{
			PlanningMicros: p.Budget.PlanningMicros, AttemptMicros: p.Budget.AttemptMicros,
			VerificationMicros: p.Budget.VerificationMicros, RepairMicros: p.Budget.RepairMicros,
			TrialMicros: p.Budget.TrialMicros, TotalMicros: p.Budget.TotalMicros,
		},
		Risk: spec.V2Risk{Tiers: slices.Clone(p.Risk.Tiers), Max: p.Risk.Max},
	}
	for name, repo := range p.Repositories {
		env.Repositories[name] = spec.V2Repository{Base: repo.Base, Read: slices.Clone(repo.Read), Write: slices.Clone(repo.Write)}
	}
	for name, version := range p.Interfaces {
		env.Interfaces[name] = spec.V2Interface{Version: version}
	}
	for name, family := range p.CheckFamilies {
		params := map[string]spec.V2Parameter{}
		for param, def := range family.Parameters {
			params[param] = def.spec()
		}
		env.Checks[name] = spec.V2CheckFamily{
			Description: family.Description, Measure: family.Measure, Parameters: params,
			Mandatory: family.Mandatory, Manual: family.Manual, ManualRole: family.ManualRole,
		}
	}
	for name, person := range p.People {
		env.People[name] = spec.V2Person{Roles: slices.Clone(person.Roles)}
	}
	for role, seats := range p.Roles {
		env.Roles[role] = seats
	}
	if err := spec.ValidateV2Envelope(env); err != nil {
		return spec.V2Envelope{}, err
	}
	env.Seal()
	return env, nil
}

// PlanningGuestSpec returns the disposable planning guest contract derived
// from the profile trial template settings. A planning guest has no public
// egress and receives no credentials.
func (p OrderV2Profile) PlanningGuestSpec() (sandbox.Spec, error) {
	t := p.Trial
	if strings.TrimSpace(t.Template) == "" || t.TimeoutSeconds < 1 || t.TimeoutSeconds > 7200 || len(t.AllowOut) == 0 {
		return sandbox.Spec{}, errors.New("profile has no valid planning guest contract")
	}
	internet := false
	return sandbox.Spec{
		Template:    t.Template,
		IdleTimeout: time.Duration(t.TimeoutSeconds) * time.Second,
		Network:     sandbox.Network{AllowInternet: &internet, AllowOut: slices.Clone(t.AllowOut)},
	}, nil
}

// profilePlanningMicros is the per-plan reservation amount. The profile may
// set a narrowed per-plan limit; otherwise the planning budget is shared over
// the operator's approved plan count.
func (d *V2Desk) profilePlanningMicros(p OrderV2Profile) int64 {
	if p.Limits.PlanningMicros > 0 {
		return p.Limits.PlanningMicros
	}
	plans := int64(max(d.policy.MaxPlans, 1))
	per := p.Budget.PlanningMicros / plans
	if per < 1 {
		per = 1
	}
	return per
}

// hasV2Profile reports whether the desk was opened with a validated profile.
func (d *V2Desk) hasV2Profile() bool { return d != nil && d.profile != nil }

// V2Profile returns the approved profile after re-reading its file and
// verifying it has not changed since startup, then rechecking policy
// consistency. A changed profile fails closed; the caller must start a fresh
// desk and build a new scope revision.
func (d *V2Desk) V2Profile() (OrderV2Profile, error) {
	if d == nil || d.profile == nil {
		return OrderV2Profile{}, errors.New("V2 profile is not configured")
	}
	profile := *d.profile
	if d.cfg.Orders.V2ProfileFile != "" {
		loaded, err := LoadOrderV2Profile(d.cfg.Orders.V2ProfileFile)
		if err != nil {
			return OrderV2Profile{}, err
		}
		if loaded.Digest() != profile.Digest() {
			return OrderV2Profile{}, errors.New("V2 profile changed after startup; fresh authorization is required")
		}
		profile = loaded
	}
	if err := profile.ValidateAgainstPolicy(d.policy, d.cfg); err != nil {
		return OrderV2Profile{}, fmt.Errorf("V2 profile: %w", err)
	}
	return profile, nil
}

// V2Envelope builds and seals the production spec.V2Envelope from the
// validated profile and policy. It runs the pre-discovery structural checks:
// profile validation and spec.ValidateV2Envelope.
func (d *V2Desk) V2Envelope() (spec.V2Envelope, error) {
	profile, err := d.V2Profile()
	if err != nil {
		return spec.V2Envelope{}, err
	}
	env, err := profile.Envelope()
	if err != nil {
		return spec.V2Envelope{}, fmt.Errorf("V2 envelope: %w", err)
	}
	if err = spec.ValidateV2Envelope(env); err != nil {
		return spec.V2Envelope{}, fmt.Errorf("V2 envelope: %w", err)
	}
	return env, nil
}

// v2VerifierDigest is the profile's verifier pin when the production profile
// is configured. Legacy library tests without a profile keep reading the
// runtime pin; a profile pin is never satisfied by a runtime pin.
func (d *V2Desk) v2VerifierDigest() string {
	if d != nil && d.profile != nil {
		return d.profile.Programs.Verifier.Digest
	}
	if d == nil {
		return ""
	}
	return d.policy.Runtime.Verifier.Digest
}

// v2Pins returns the profile-derived qualification/trial program pins.
func (d *V2Desk) v2ProgramPins() (OrderV2ProfilePrograms, error) {
	profile, err := d.V2Profile()
	if err != nil {
		return OrderV2ProfilePrograms{}, err
	}
	return profile.Programs, nil
}
