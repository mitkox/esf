package forge

import (
	"errors"
	"fmt"
	"strings"
)

// Read-only clone credentials
//
// Intake and repository preparation need to read a repository. They must never
// hold a merge or deploy credential: those are a different authority owned by
// the shipping path, and a connector staged for a sandbox must not make them
// reachable. This file defines the intake credential surface so that boundary
// is a type, not a convention.

// CredentialRole names the authority a credential carries.
type CredentialRole string

const (
	// CredentialCloneReadOnly may read a private repository at an exact
	// revision. It cannot push, merge or deploy.
	CredentialCloneReadOnly CredentialRole = "clone-read-only"
	// CredentialMerge may merge an approved change. Intake never holds it.
	CredentialMerge CredentialRole = "merge"
	// CredentialDeploy may deploy or roll back. Intake never holds it.
	CredentialDeploy CredentialRole = "deploy"
)

// CloneCredential is the read-only credential used only for repository
// preparation. Its value is unexported and its formatting methods redact it.
type CloneCredential struct {
	value string
}

// Configured reports whether a clone credential was loaded.
func (c CloneCredential) Configured() bool { return c.value != "" }

// Role reports the credential's authority.
func (c CloneCredential) Role() CredentialRole { return CredentialCloneReadOnly }

// String redacts the credential so it cannot reach a log or an error.
func (c CloneCredential) String() string { return "[REDACTED]" }

// GoString redacts the credential in %#v output.
func (c CloneCredential) GoString() string { return "forge.CloneCredential{value: [REDACTED]}" }

// Reveal returns the credential value for the repository preparation path
// only. Callers must not log, store or stage it into a sandbox file; the
// repository provider injects it for the clone command and discards it.
func (c CloneCredential) Reveal() string { return c.value }

// LoadReadOnlyCloneCredential reads the clone credential through the shared
// private-file reader. A missing path returns the zero credential.
func LoadReadOnlyCloneCredential(path string) (CloneCredential, error) {
	if strings.TrimSpace(path) == "" {
		return CloneCredential{}, nil
	}
	body, err := readForgeSecret(path, "read-only clone credential")
	if err != nil {
		return CloneCredential{}, err
	}
	value := strings.TrimSpace(string(body))
	if value == "" {
		return CloneCredential{}, errors.New("read-only clone credential is empty")
	}
	if strings.ContainsAny(value, " \t\r\n") {
		return CloneCredential{}, errors.New("read-only clone credential must not contain whitespace")
	}
	return CloneCredential{value: value}, nil
}

// IntakeCredentials is the complete credential set intake holds: exactly the
// read-only clone credential. Merge and deploy credentials are not fields, so
// no intake code path can reach them.
type IntakeCredentials struct {
	Clone CloneCredential
}

// Roles returns the roles this set can provide, in canonical order.
func (c IntakeCredentials) Roles() []CredentialRole {
	if c.Clone.Configured() {
		return []CredentialRole{CredentialCloneReadOnly}
	}
	return nil
}

// HasRole reports whether the set carries role. Merge and deploy always fail:
// omitting the field is the enforcement.
func (c IntakeCredentials) HasRole(role CredentialRole) bool {
	return role == CredentialCloneReadOnly && c.Clone.Configured()
}

// MergeOrDeployReachable reports whether a merge or deploy credential is
// reachable from intake. It is always false by construction and exists so a
// test can assert the contract instead of trusting a comment.
func (c IntakeCredentials) MergeOrDeployReachable() bool {
	for _, role := range c.Roles() {
		if role == CredentialMerge || role == CredentialDeploy {
			return true
		}
	}
	return false
}

// String redacts the whole set.
func (c IntakeCredentials) String() string {
	return fmt.Sprintf("forge.IntakeCredentials{clone_configured:%t}", c.Clone.Configured())
}
