// Package forge is the factory's forge-native intake contract and signed
// ingress.
//
// It defines the untrusted work-item payload, the operator mapping that resolves
// every execution resource, one normalization path shared by the webhook, the
// schedule and the CLI, HMAC-signed webhook verification, delivery deduplication
// and the reconciliation sweep. It never executes a payload-selected resource:
// the payload carries work-item facts, while only operator configuration maps a
// work item to a repository, revision, harness, verification profile, scope,
// deploy target, environment, risk policy and human sponsor.
//
// The package is deliberately below the factory: it imports identity, transport
// and repository validation, but not internal/factory. The lifecycle intake
// entry converts a ChangeRequest into a durable change there.
//
// The package also owns the provider-agnostic delivery contract of the
// forge-native lifecycle: capability-declaring Forge, CI and MergeExecutor
// adapters, the GitHub reference forge adapter, authenticated CI result
// ingestion, the signed merge-executor transport and a durable status-writeback
// outbox. The Forge capability set covers branch, pull-request, ready-for-review,
// status, comment, review-read, permission-read, evidence-writeback and merge
// operations. Review reads expose every provider fact and collapse a
// superseded decision per actor, so an approval a later review replaced is
// never reported Verified. A delivery adapter publishes and reads provider
// facts only; approval authority, merge gating and factory truth stay in
// internal/factory, which imports this package.
package forge

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/mitkox/esf/internal/identity"
)

// RawWorkItem is the untrusted, provider-neutral work-item payload.
//
// Only the fields above the selector block describe the work item. The selector
// fields exist so normalization can record or refuse a payload that tries to
// choose execution resources; no field here is ever used to resolve them.
type RawWorkItem struct {
	// WorkItemID is the provider's stable work-item identifier.
	WorkItemID string `json:"work_item_id"`
	// WorkItemRevision identifies the work-item version. A new revision is a
	// new change; the same revision always converges on one change.
	WorkItemRevision string `json:"work_item_revision"`
	// DeliveryID is the provider's delivery identifier for a webhook request.
	// For CLI and schedule channels it is derived deterministically.
	DeliveryID string `json:"delivery_id,omitempty"`
	// Requester is the provider-reported author. It is resolved against the
	// provider before intake; it is never trusted as an authenticated actor.
	Requester string `json:"requester"`
	// RequesterKind is the provider's account type claim (for example "User"
	// or "Bot"). It is evidence for the provider resolution, never authority.
	RequesterKind string `json:"requester_kind,omitempty"`
	Title         string `json:"title"`
	Body          string `json:"body"`
	// WorkType is the provider's work-item type. Operator mapping may override
	// it; triage later classifies the enforceable type.
	WorkType string `json:"work_type,omitempty"`

	// ── Selector fields. Captured only to be ignored or refused. ────────────

	Repository          string `json:"repository,omitempty"`
	Revision            string `json:"revision,omitempty"`
	Harness             string `json:"harness,omitempty"`
	Executable          string `json:"executable,omitempty"`
	BaseBranch          string `json:"base_branch,omitempty"`
	Environment         string `json:"environment,omitempty"`
	Scope               string `json:"scope,omitempty"`
	RiskTier            string `json:"risk_tier,omitempty"`
	GateProfile         string `json:"gate_profile,omitempty"`
	VerificationProfile string `json:"verification_profile,omitempty"`
	DeployTarget        string `json:"deploy_target,omitempty"`
	HostPath            string `json:"host_path,omitempty"`
}

// Mapping is the operator's mapping from a work item to its execution
// resources. It is configuration; no payload field can add to or override it.
type Mapping struct {
	Repository          string `toml:"repository"`
	BaseBranch          string `toml:"base_branch"`
	Revision            string `toml:"revision"`
	Harness             string `toml:"harness"`
	VerificationProfile string `toml:"verification_profile"`
	Scope               string `toml:"scope"`
	DeployTarget        string `toml:"deploy_target"`
	Environment         string `toml:"environment"`
	RiskPolicy          string `toml:"risk_policy"`
	WorkType            string `toml:"work_type"`
	// Sponsor is the operator-configured human owner recorded at intake. It is
	// an accountability record, never an approval.
	Sponsor string `toml:"sponsor"`
}

// Validate checks that the mapping can resolve every execution resource.
func (m Mapping) Validate() error {
	if err := m.validateExecution(); err != nil {
		return err
	}
	if strings.TrimSpace(m.Sponsor) == "" {
		return errors.New("mapping: sponsor is required (a human owner is recorded at intake and is never an approval)")
	}
	return nil
}

// validateExecution is Validate without the sponsor requirement. Normalization
// runs it so a webhook cannot reach execution with an incomplete mapping.
func (m Mapping) validateExecution() error {
	var problems []string
	required := []struct {
		field string
		value string
	}{
		{"repository", m.Repository},
		{"base_branch", m.BaseBranch},
		{"revision", m.Revision},
		{"harness", m.Harness},
		{"verification_profile", m.VerificationProfile},
		{"scope", m.Scope},
		{"risk_policy", m.RiskPolicy},
	}
	for _, entry := range required {
		if strings.TrimSpace(entry.value) == "" {
			problems = append(problems, entry.field+" is required")
		}
	}
	if len(problems) > 0 {
		return errors.New("mapping: " + strings.Join(problems, "; "))
	}
	if strings.ContainsAny(m.Repository, "\x00\r\n") || strings.ContainsAny(m.Revision, "\x00\r\n") {
		return errors.New("mapping: repository and revision must not contain control characters")
	}
	if _, err := ValidateSelectorValue("revision", m.Revision); err != nil {
		return err
	}
	if _, err := ValidateSelectorValue("base_branch", m.BaseBranch); err != nil {
		return err
	}
	return nil
}

// ChangeRequest is the single normalized intake result. Every execution field
// comes from the operator mapping; the payload contributes only work-item facts.
type ChangeRequest struct {
	// ChangeID is deterministic from source, work-item and work-item revision,
	// so duplicate and out-of-order deliveries converge on one change.
	ChangeID string `json:"change_id"`
	// WorkItemID and WorkItemRevision are the provider's work-item identity.
	WorkItemID       string `json:"work_item_id"`
	WorkItemRevision string `json:"work_item_revision"`
	// Source is the configured source key, and Requester the provider-reported
	// author whose permission the provider resolved.
	Source     string `json:"source"`
	DeliveryID string `json:"delivery_id"`
	Requester  string `json:"requester"`
	// Actor is the identity the provider resolved for Requester. It is
	// attribution only and never approval authority.
	Actor identity.Actor `json:"actor"`
	// Sponsor is the operator-configured owner recorded at intake. It is not an
	// approval.
	Sponsor  string `json:"sponsor"`
	WorkType string `json:"work_type"`
	// InputDigest binds the change to the exact normalized input.
	InputDigest string `json:"input_digest"`
	// Task is the implementation prompt built from the work item's title and
	// body. It is the only payload text that reaches a run.
	Task string `json:"task"`
	// IgnoredSelectors names payload fields that attempted to select execution
	// resources and were ignored. They are evidence, never authority.
	IgnoredSelectors []string `json:"ignored_selectors,omitempty"`

	Repository          string `json:"repository"`
	BaseBranch          string `json:"base_branch"`
	Revision            string `json:"revision"`
	Harness             string `json:"harness"`
	VerificationProfile string `json:"verification_profile"`
	Scope               string `json:"scope"`
	DeployTarget        string `json:"deploy_target,omitempty"`
	Environment         string `json:"environment,omitempty"`
	RiskPolicy          string `json:"risk_policy"`
}

// SelectorError reports payload fields that tried to select execution
// authority. Normalization refuses the whole delivery rather than trying to
// guess which value the operator intended.
type SelectorError struct {
	Fields []string
}

func (e *SelectorError) Error() string {
	return "payload attempts to select operator authority: " + strings.Join(e.Fields, ", ")
}

// ErrInvalidPayload marks a well-formed request whose work-item payload
// violates the intake contract. It is the provider's error: the delivery is
// refused with HTTP 400 and retrying it unchanged cannot succeed. Store,
// dedupe and Temporal failures are not payload errors and stay retryable.
var ErrInvalidPayload = errors.New("forge: invalid work item payload")

// ValidationError reports one untrusted payload field that fails the intake
// contract. Detail names the field and the rule but never echoes a payload
// value, so the message is bounded and safe to return to the provider.
type ValidationError struct {
	Detail string
}

func (e *ValidationError) Error() string {
	return ErrInvalidPayload.Error() + ": " + strings.TrimSpace(e.Detail)
}

// Unwrap lets errors.Is(err, ErrInvalidPayload) match a validation refusal.
func (e *ValidationError) Unwrap() error { return ErrInvalidPayload }

// invalidPayload builds one typed payload refusal.
func invalidPayload(detail string) error {
	return &ValidationError{Detail: detail}
}

// ErrDuplicateDelivery reports a provider delivery that already completed.
var ErrDuplicateDelivery = errors.New("forge: webhook delivery was already accepted")

// ErrActorNotWritable reports a requester whose provider permission does not
// include write access to the mapped repository.
var ErrActorNotWritable = errors.New("forge: requester has no write permission on the mapped repository")

// ErrActorUnverified reports a requester the provider did not verify. A
// provider channel may not start a change for an unverified account; the
// operator channel is the explicit exception.
var ErrActorUnverified = errors.New("forge: requester is not a provider-verified account")

// ErrSponsorRequired reports an intake path with no resolvable human sponsor.
var ErrSponsorRequired = errors.New("forge: no human sponsor is configured for intake")

// ignoredSelectorFields may appear in a payload and are recorded but ignored:
// the operator mapping always supplies them.
var ignoredSelectorFields = []string{"repository", "revision", "harness", "executable"}

// rejectedSelectorFields may not appear in a payload at all: naming one is a
// refusal, because these values bound the change's authority.
var rejectedSelectorFields = []string{
	"base_branch", "environment", "scope", "risk_tier",
	"gate_profile", "verification_profile", "deploy_target", "host_path",
}

// selectorValue returns the payload's value for a selector field.
func selectorValue(raw RawWorkItem, field string) string {
	switch field {
	case "repository":
		return raw.Repository
	case "revision":
		return raw.Revision
	case "harness":
		return raw.Harness
	case "executable":
		return raw.Executable
	case "base_branch":
		return raw.BaseBranch
	case "environment":
		return raw.Environment
	case "scope":
		return raw.Scope
	case "risk_tier":
		return raw.RiskTier
	case "gate_profile":
		return raw.GateProfile
	case "verification_profile":
		return raw.VerificationProfile
	case "deploy_target":
		return raw.DeployTarget
	case "host_path":
		return raw.HostPath
	default:
		return ""
	}
}

// ValidateSelectorValue applies the shared grammar to an operator-supplied
// selector value: non-empty, bounded, no control characters and no leading
// dash (the value is passed as an argv element later).
func ValidateSelectorValue(field, value string) (string, error) {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return "", fmt.Errorf("%s is required", field)
	}
	if strings.HasPrefix(trimmed, "-") {
		return "", fmt.Errorf("%s must not begin with '-'", field)
	}
	if strings.ContainsAny(trimmed, "\x00\n\r\t") {
		return "", fmt.Errorf("%s contains control characters", field)
	}
	if len(trimmed) > 256 {
		return "", fmt.Errorf("%s is unreasonably long", field)
	}
	return trimmed, nil
}

// Normalize is the one path from an untrusted work item to a change request.
//
// It refuses payload attempts to select authority (base branch, environment,
// scope, risk tier, gate or verification profile, deploy target, host path) and
// records-and-ignores attempts to select execution resources (repository,
// revision, harness, executable). The operator mapping supplies every execution
// field.
func Normalize(raw RawWorkItem, sourceName string, mapping Mapping) (ChangeRequest, error) {
	if strings.TrimSpace(sourceName) == "" {
		return ChangeRequest{}, errors.New("forge: source name is required")
	}
	if err := mapping.validateExecution(); err != nil {
		return ChangeRequest{}, err
	}

	workItemID, err := normalizeWorkItemID(raw.WorkItemID)
	if err != nil {
		return ChangeRequest{}, err
	}
	workItemRevision, err := ValidateSelectorValue("work_item_revision", raw.WorkItemRevision)
	if err != nil {
		return ChangeRequest{}, invalidPayload(err.Error())
	}
	requester, err := ValidateSelectorValue("requester", raw.Requester)
	if err != nil {
		return ChangeRequest{}, invalidPayload(err.Error())
	}
	title := strings.TrimSpace(raw.Title)
	if title == "" {
		return ChangeRequest{}, invalidPayload("work item title is required")
	}
	if len(title) > maxTitleBytes {
		return ChangeRequest{}, invalidPayload(fmt.Sprintf("work item title exceeds %d bytes", maxTitleBytes))
	}
	body := strings.TrimSpace(raw.Body)
	if len(body) > maxBodyTextBytes {
		return ChangeRequest{}, invalidPayload(fmt.Sprintf("work item body exceeds %d bytes", maxBodyTextBytes))
	}

	var rejected []string
	for _, field := range rejectedSelectorFields {
		if strings.TrimSpace(selectorValue(raw, field)) != "" {
			rejected = append(rejected, field)
		}
	}
	if len(rejected) > 0 {
		return ChangeRequest{}, &SelectorError{Fields: rejected}
	}
	var ignored []string
	for _, field := range ignoredSelectorFields {
		if strings.TrimSpace(selectorValue(raw, field)) != "" {
			ignored = append(ignored, field)
		}
	}

	workType := strings.TrimSpace(mapping.WorkType)
	workTypeFromMapping := workType != ""
	if workType == "" {
		workType = strings.TrimSpace(raw.WorkType)
	}
	if workType == "" {
		workType = "unspecified"
	}
	if _, err := ValidateSelectorValue("work_type", workType); err != nil {
		if workTypeFromMapping {
			// An invalid operator mapping is not the provider's mistake.
			return ChangeRequest{}, err
		}
		return ChangeRequest{}, invalidPayload(err.Error())
	}

	task := title
	if body != "" {
		task = title + "\n\n" + body
	}

	request := ChangeRequest{
		ChangeID:            ChangeIDFor(sourceName, workItemID, workItemRevision),
		WorkItemID:          workItemID,
		WorkItemRevision:    workItemRevision,
		Source:              sourceName,
		DeliveryID:          strings.TrimSpace(raw.DeliveryID),
		Requester:           requester,
		Sponsor:             strings.TrimSpace(mapping.Sponsor),
		WorkType:            workType,
		Task:                task,
		IgnoredSelectors:    ignored,
		Repository:          mapping.Repository,
		BaseBranch:          mapping.BaseBranch,
		Revision:            mapping.Revision,
		Harness:             mapping.Harness,
		VerificationProfile: mapping.VerificationProfile,
		Scope:               mapping.Scope,
		DeployTarget:        mapping.DeployTarget,
		Environment:         mapping.Environment,
		RiskPolicy:          mapping.RiskPolicy,
	}
	request.InputDigest = InputDigest(request, workItemID, workItemRevision, title, body)
	return request, nil
}

const (
	maxWorkItemIDBytes = 256
	maxTitleBytes      = 4096
	maxBodyTextBytes   = 512 * 1024
)

func normalizeWorkItemID(value string) (string, error) {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return "", invalidPayload("work_item_id is required")
	}
	if strings.ContainsAny(trimmed, "\x00\n\r\t") {
		return "", invalidPayload("work_item_id contains control characters")
	}
	if len(trimmed) > maxWorkItemIDBytes {
		return "", invalidPayload("work_item_id is unreasonably long")
	}
	// The id is evidence and input to a digest, never a path segment.
	if strings.ContainsAny(trimmed, `/\`) {
		return "", invalidPayload("work_item_id must not contain path separators")
	}
	return trimmed, nil
}

// ChangeIDFor derives the deterministic change identity for a work-item
// revision. The same source and revision always address one change.
func ChangeIDFor(source, workItemID, workItemRevision string) string {
	sum := sha256.Sum256([]byte("esf-forge-intake\x00" + source + "\x00" + workItemID + "\x00" + workItemRevision))
	return "forge-" + hex.EncodeToString(sum[:16])
}

// InputDigest is the SHA-256 of the exact normalized work-item input. It is the
// digest the change records and later policy and evidence stages bind to.
func InputDigest(request ChangeRequest, workItemID, workItemRevision, title, body string) string {
	canonical, _ := json.Marshal(struct {
		Source           string `json:"source"`
		WorkItemID       string `json:"work_item_id"`
		WorkItemRevision string `json:"work_item_revision"`
		Requester        string `json:"requester"`
		Title            string `json:"title"`
		Body             string `json:"body"`
		WorkType         string `json:"work_type"`
	}{
		Source: request.Source, WorkItemID: workItemID, WorkItemRevision: workItemRevision,
		Requester: request.Requester, Title: title, Body: body, WorkType: request.WorkType,
	})
	sum := sha256.Sum256(canonical)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// DeliveryIDFor derives a deterministic delivery id for the channels that have
// no provider delivery id (CLI and schedule), so a repeated invocation is
// idempotent rather than a replay.
func DeliveryIDFor(source, workItemID, workItemRevision string) string {
	return ChangeIDFor(source, workItemID, workItemRevision)
}

// Delivery is one accepted provider delivery, recorded for replay refusal.
type Delivery struct {
	Source     string    `json:"source"`
	DeliveryID string    `json:"delivery_id"`
	ChangeID   string    `json:"change_id"`
	At         time.Time `json:"at"`
}

// IntakeRecord indexes one accepted work-item revision to its change.
type IntakeRecord struct {
	Source           string    `json:"source"`
	WorkItemID       string    `json:"work_item_id"`
	WorkItemRevision string    `json:"work_item_revision"`
	DeliveryID       string    `json:"delivery_id"`
	InputDigest      string    `json:"input_digest"`
	ChangeID         string    `json:"change_id"`
	At               time.Time `json:"at"`
}
