// Package identity defines the factory's scoped service identity model.
//
// A service credential's role is decided by the operator configuration slot it
// is read from, never by the token contents or a request. The package also owns
// the actor attribution type used by the audit log and the authorization matrix
// for lifecycle actions, so every surface applies the same role boundaries.
//
// Nothing here mints, logs or persists a token value. Credentials are held in
// memory for comparison and reported only as a role plus a file validity.
package identity

import (
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	"github.com/mitkox/esf/internal/httpsecurity"
	"github.com/mitkox/esf/internal/secretfile"
)

// MaxTokenFileBytes bounds a service token file. A token is a short ASCII
// credential, not a document.
const MaxTokenFileBytes int64 = 4096

// Role is the configured scope of a service credential.
//
// The role comes from the slot the token file is configured in. Nothing inside
// the file and nothing in a request can select or widen it.
type Role string

const (
	// RoleOperator is the human operator's automated surface: it may answer a
	// direct-run review gate and perform lifecycle operator actions.
	RoleOperator Role = "operator"
	// RolePipeline may submit work and read the work it submitted, but it may
	// not act on another principal's change or answer an approval gate.
	RolePipeline Role = "pipeline"
	// RoleReadOnly may read lifecycle state and evidence, never mutate it.
	RoleReadOnly Role = "read-only"
)

// roleOrder is the single canonical order for roles. Deterministic ordering
// keeps validation errors and duplicate attribution reproducible.
var roleOrder = []Role{RoleOperator, RolePipeline, RoleReadOnly}

// Roles returns the supported roles in canonical order.
func Roles() []Role {
	return append([]Role(nil), roleOrder...)
}

// Valid reports whether r is a supported role.
func (r Role) Valid() bool {
	for _, role := range roleOrder {
		if r == role {
			return true
		}
	}
	return false
}

// String returns the configured role name.
func (r Role) String() string { return string(r) }

// ParseRole parses a configured role name exactly. There is deliberately no
// case folding or alias: a misspelled role must fail, not resolve to a
// different scope.
func ParseRole(value string) (Role, error) {
	role := Role(value)
	if !role.Valid() {
		return "", fmt.Errorf("identity: unknown role %q (want operator, pipeline or read-only)", value)
	}
	return role, nil
}

func (r Role) rank() int {
	for i, role := range roleOrder {
		if r == role {
			return i
		}
	}
	return len(roleOrder)
}

// Source is where an actor's identity was established.
type Source string

const (
	// SourceCLI is a local operating-system user invoking the CLI.
	SourceCLI Source = "cli"
	// SourceForge is a forge-verified identity, including a Teams user whose
	// linked forge account the provider verified.
	SourceForge Source = "forge"
	// SourceWebhook is the authenticated intake path of a signed webhook.
	SourceWebhook Source = "webhook"
	// SourceSystem is factory-internal automation with no external identity.
	SourceSystem Source = "system"
	// SourceService is a configured scoped service token.
	SourceService Source = "service"
)

// Valid reports whether s is a recognised actor source.
func (s Source) Valid() bool {
	switch s {
	case SourceCLI, SourceForge, SourceWebhook, SourceSystem, SourceService:
		return true
	default:
		return false
	}
}

// Actor is a stable, auditable identity.
//
// Verified must be set only by the authentication path that established the
// identity. A caller-supplied identifier, a payload field or a legacy OS
// username is never a verified actor, so it must leave Verified false.
type Actor struct {
	// ID is the stable identifier. For a service token it is derived from the
	// configured role, so rotating the token does not rewrite history.
	ID string `json:"id"`
	// Source is where the identity was established.
	Source Source `json:"source"`
	// Verified reports whether an authentication path established the identity.
	Verified bool `json:"verified"`
}

// Validate checks that the actor names an identity and a known source.
func (a Actor) Validate() error {
	if strings.TrimSpace(a.ID) == "" {
		return errors.New("identity: actor id is required")
	}
	if !a.Source.Valid() {
		return fmt.Errorf("identity: unknown actor source %q", a.Source)
	}
	return nil
}

// HumanApprovalEligible reports whether the actor may satisfy a human-required
// lifecycle approval.
//
// Only a provider-verified forge identity qualifies; a Teams approval resolves
// through the verified Teams-to-forge link and is recorded with source forge.
// A service token, a local CLI user, a webhook or a system actor never
// satisfies a human-required tier.
func (a Actor) HumanApprovalEligible() bool {
	return a.Validate() == nil && a.Verified && a.Source == SourceForge
}

// ServiceActor returns the verified actor a configured role token
// authenticates as.
func ServiceActor(role Role) Actor {
	return Actor{ID: "service:" + string(role), Source: SourceService, Verified: true}
}

// Action is one operation whose authorization the identity layer decides.
type Action string

const (
	// ActionApprove answers the direct-run review gate. It is the only approve
	// an operator token may send. It is never a lifecycle approval: a
	// human-required lifecycle tier needs a provider-verified human actor, and
	// no service role is granted a lifecycle approve action.
	ActionApprove Action = "approve"
	// ActionLifecycleApprove answers a human-required lifecycle tier. No
	// service role is granted it; the approval must come from a provider-verified
	// human actor through the forge or Teams path.
	ActionLifecycleApprove Action = "lifecycle-approve"
	// ActionSubmit creates a run or change through an authenticated surface.
	ActionSubmit Action = "submit"
	// ActionRead reads lifecycle state and evidence for any principal.
	ActionRead Action = "read"
	// ActionReadOwn reads lifecycle state and evidence for a change the
	// principal itself submitted. A pipeline has only this read grant.
	ActionReadOwn Action = "read-own"
	// ActionMerge merges an approved change.
	ActionMerge Action = "merge"
	// ActionDeploy deploys a merged revision.
	ActionDeploy Action = "deploy"
	// ActionRollback rolls a deployment back to its prior revision.
	ActionRollback Action = "rollback"
	// ActionCancel cancels in-flight change work.
	ActionCancel Action = "cancel"
	// ActionReopen reopens a terminal change as an audited operator action.
	ActionReopen Action = "reopen"
	// ActionSupersede supersedes a terminal change with another change.
	ActionSupersede Action = "supersede"
	// ActionReconcile resolves an ambiguous external operation.
	ActionReconcile Action = "reconcile"
)

// authorizationMatrix is the single role-to-action grant table. A missing
// entry is a denial; there is no wildcard and no implicit operator access.
var authorizationMatrix = map[Role]map[Action]bool{
	RoleOperator: {
		ActionApprove:   true,
		ActionSubmit:    true,
		ActionRead:      true,
		ActionMerge:     true,
		ActionDeploy:    true,
		ActionRollback:  true,
		ActionCancel:    true,
		ActionReopen:    true,
		ActionSupersede: true,
		ActionReconcile: true,
	},
	RolePipeline: {
		ActionSubmit:  true,
		ActionReadOwn: true,
	},
	RoleReadOnly: {
		ActionRead: true,
	},
}

// Allowed reports whether role authorizes action. An unrecognised role or
// action is denied.
func Allowed(role Role, action Action) bool {
	return authorizationMatrix[role][action]
}

// Principal is a verified actor plus the role its credential grants.
type Principal struct {
	Actor Actor `json:"actor"`
	Role  Role  `json:"role"`
}

// Allows reports whether the principal's role authorizes action.
func (p Principal) Allows(action Action) bool { return Allowed(p.Role, action) }

// CredentialFile is one configured role token file. Role is assigned by the
// configuration slot; the file supplies only the secret.
type CredentialFile struct {
	Role Role
	Path string
}

// CredentialStatus is the safe-to-display result of checking one credential
// file. It never contains token material.
type CredentialStatus struct {
	Role    Role
	Path    string
	Valid   bool
	Problem string
}

// Credentials holds the verified service tokens keyed by their configured
// role. The map is unexported so a caller that has not presented a token cannot
// read one back out.
type Credentials struct {
	tokens map[Role]string
}

type checkedCredential struct {
	file    CredentialFile
	token   string
	problem string
}

// LoadTokenFile reads one private service token file through the shared
// bounded, owner-only reader and validates the shared credential grammar.
//
// Surrounding whitespace (a trailing newline, for example) is trimmed, because
// an editor or a systemd credential may add it. Any embedded whitespace or
// other non-grammar byte is rejected.
func LoadTokenFile(path string) (string, error) {
	if strings.TrimSpace(path) == "" {
		return "", errors.New("token file path is required")
	}
	if !filepath.IsAbs(path) {
		return "", errors.New("token file path must be absolute")
	}
	body, err := secretfile.Read(path, MaxTokenFileBytes)
	if err != nil {
		return "", err
	}
	token := strings.TrimSpace(string(body))
	if !httpsecurity.ValidServiceToken(token) {
		return "", fmt.Errorf("token must contain at least %d characters from the ASCII bearer token alphabet", httpsecurity.ServiceTokenMinLength)
	}
	return token, nil
}

// CheckCredentials reports each configured role file's validity without
// returning any token value. A disabled identity configuration has no
// configured files and should not call this.
func CheckCredentials(files []CredentialFile) []CredentialStatus {
	checked := checkCredentials(files)
	statuses := make([]CredentialStatus, 0, len(checked))
	for _, c := range checked {
		statuses = append(statuses, CredentialStatus{
			Role:    c.file.Role,
			Path:    c.file.Path,
			Valid:   c.problem == "",
			Problem: c.problem,
		})
	}
	return statuses
}

// LoadCredentials validates and loads one token per configured role.
//
// Paths must be absolute and distinct, each file must be an owner-only regular
// file, each token must satisfy the shared grammar, and no two roles may share
// a token value. Error messages name roles and paths, never values.
func LoadCredentials(files []CredentialFile) (*Credentials, error) {
	checked := checkCredentials(files)
	if len(checked) == 0 {
		return nil, errors.New("identity: at least one role token file is required")
	}
	var problems []string
	tokens := make(map[Role]string, len(checked))
	for _, c := range checked {
		if c.problem == "" {
			tokens[c.file.Role] = c.token
			continue
		}
		path := strings.TrimSpace(c.file.Path)
		switch {
		case path == "":
			problems = append(problems, fmt.Sprintf("%s: %s", c.file.Role, c.problem))
		default:
			problems = append(problems, fmt.Sprintf("%s token file %s: %s", c.file.Role, path, c.problem))
		}
	}
	if len(problems) > 0 {
		return nil, fmt.Errorf("identity: %s", strings.Join(problems, "; "))
	}
	return &Credentials{tokens: tokens}, nil
}

// Authenticate resolves a presented token to the actor of the configuration
// slot that holds it. The role is never inferred from the token itself.
func (c *Credentials) Authenticate(presented string) (Principal, bool) {
	if c == nil || !httpsecurity.ValidServiceToken(presented) {
		return Principal{}, false
	}
	matched := Role("")
	found := false
	// Compare against every configured role and remember the match, so the
	// work done does not reveal which role a wrong token was closest to.
	for _, role := range roleOrder {
		token, ok := c.tokens[role]
		if !ok {
			continue
		}
		if httpsecurity.MatchToken(presented, token) {
			matched = role
			found = true
		}
	}
	if !found {
		return Principal{}, false
	}
	return Principal{Actor: ServiceActor(matched), Role: matched}, true
}

func checkCredentials(files []CredentialFile) []checkedCredential {
	ordered := append([]CredentialFile(nil), files...)
	sort.SliceStable(ordered, func(i, j int) bool { return ordered[i].Role.rank() < ordered[j].Role.rank() })

	checked := make([]checkedCredential, 0, len(ordered))
	seenRoles := make(map[Role]bool, len(ordered))
	seenPaths := make(map[string]Role, len(ordered))
	var accepted []checkedCredential
	for _, file := range ordered {
		problem, token := checkCredential(file, seenRoles, seenPaths, accepted)
		result := checkedCredential{file: file, token: token, problem: problem}
		if problem == "" {
			accepted = append(accepted, result)
		}
		checked = append(checked, result)
	}
	return checked
}

func checkCredential(file CredentialFile, seenRoles map[Role]bool, seenPaths map[string]Role, accepted []checkedCredential) (string, string) {
	if !file.Role.Valid() {
		return fmt.Sprintf("unknown role %q", file.Role), ""
	}
	if seenRoles[file.Role] {
		return "role is configured more than once", ""
	}
	seenRoles[file.Role] = true

	path := strings.TrimSpace(file.Path)
	if path == "" {
		return "token file path is required", ""
	}
	if !filepath.IsAbs(path) {
		return "token file path must be absolute", ""
	}
	clean := filepath.Clean(path)
	if prior, ok := seenPaths[clean]; ok {
		return fmt.Sprintf("token file path duplicates the %s role", prior), ""
	}
	seenPaths[clean] = file.Role

	token, err := LoadTokenFile(path)
	if err != nil {
		return err.Error(), ""
	}
	for _, prior := range accepted {
		if httpsecurity.MatchToken(token, prior.token) {
			return fmt.Sprintf("token value duplicates the %s role; each role needs its own token", prior.file.Role), ""
		}
	}
	return "", token
}
