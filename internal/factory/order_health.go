package factory

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/mitkox/esf/internal/chat"
	"github.com/mitkox/esf/internal/evidence"
	"github.com/mitkox/esf/internal/httpsecurity"
	"github.com/mitkox/esf/internal/sandbox"
	"github.com/mitkox/esf/internal/secretfile"
)

// OrderHealth is a private polling result for an operator's alert manager.
// Omit subject IDs, people, provider errors, prompts and measurement data.
type OrderHealth struct {
	Stage          string    `json:"stage"`
	Updated        time.Time `json:"updated"`
	Attempts       int       `json:"attempts"`
	Repairs        int       `json:"repairs"`
	Plans          int       `json:"plans"`
	ReservedMicros int64     `json:"reserved_micros"`
	Pending        int       `json:"pending"`
	Alerts         []string  `json:"alerts"`
}

func (d *OrderDesk) Health(id string, staleAfter time.Duration) (OrderHealth, error) {
	var s WorkOrder
	if _, err := d.journal.load(id, &s); err != nil || s.ID != id || s.Project != d.policy.Project || staleAfter <= 0 {
		return OrderHealth{}, errors.New("cannot establish work order health")
	}
	now := time.Now()
	h := OrderHealth{Stage: s.Stage, Updated: s.Updated, Attempts: s.Attempts, Repairs: s.Repairs, Plans: s.Plans, ReservedMicros: s.Spent, Pending: len(s.Run.Pending), Alerts: []string{}}
	alert := func(code string) { h.Alerts = append(h.Alerts, code) }
	switch s.Stage {
	case "Attested", "Rejected", "Cancelled":
		return h, nil
	case "Held":
		alert("held")
	case "Draft":
		if s.Plans >= d.policy.MaxPlans {
			alert("planning_limit")
		}
	case "Planning":
	case "SpecReview", "ArtifactReady":
		if d.reviewPolicy(s) != nil {
			alert("review_blocked")
		}
		if s.Stage == "ArtifactReady" && d.verifyCandidate(s) != nil {
			alert("evidence_invalid")
		}
	case "Running":
		if d.active(s) != nil {
			alert("grant_invalid")
		}
	default:
		alert("unknown_stage")
	}
	if oneOf(s.Stage, "Draft", "SpecReview", "ArtifactReady") {
		lifetime := d.cfg.RiskPolicySnapshot(d.policy.RiskPolicy).Policy.ApprovalLifetime.Std()
		expired := slices.ContainsFunc(s.Review.Votes, func(v OrderVote) bool { return !v.current(now, lifetime) })
		for _, c := range s.Review.Pending {
			expired = expired || !now.Before(c.ExpiresAt) || now.Sub(c.IssuedAt) > chat.DefaultReplayWindow
		}
		if expired {
			alert("review_expired")
		}
	}
	if s.Updated.After(now) || now.Sub(s.Updated) >= staleAfter {
		alert("stale")
	}
	if d.validateInputs(s, now) != nil {
		alert("inputs_or_policy_invalid")
	}
	return h, nil
}

// ── V2 activation matrix ────────────────────────────────────────────────────

// The V2 activation matrix is the operator-facing switch from
// docs/order-deployment.md. KTD1 keeps V2 opt-in: the empty mode is the
// disabled row, so an existing installation stays on V1 without changing any
// configuration.
type V2ActivationRow struct {
	Mode              string `json:"mode"`
	Enabled           bool   `json:"enabled"`
	AcceptsNewOrders  bool   `json:"accepts_new_orders"`
	ProtectedDispatch bool   `json:"protected_dispatch"`
	ServesDecisions   bool   `json:"serves_decisions"`
	WritesJournal     bool   `json:"writes_journal"`
	Summary           string `json:"summary"`
}

var v2ActivationRows = []V2ActivationRow{
	{Mode: V2Disabled, Summary: "V1 only; every V2 endpoint refuses"},
	{Mode: V2Shadow, Enabled: true, AcceptsNewOrders: true, ServesDecisions: true, WritesJournal: true,
		Summary: "bounded planning and drafts only, no protected dispatch"},
	{Mode: V2Protected, Enabled: true, AcceptsNewOrders: true, ProtectedDispatch: true, ServesDecisions: true, WritesJournal: true,
		Summary: "new orders with protected dispatch"},
	{Mode: V2Drain, Enabled: true, ServesDecisions: true, WritesJournal: true,
		Summary: "refuse new orders; serve active decisions, cleanup, reconciliation and exports"},
}

// V2ActivationMatrix returns a copy of the supported rows. The empty mode is
// reported as disabled.
func V2ActivationMatrix() []V2ActivationRow { return slices.Clone(v2ActivationRows) }

// V2ActivationRowFor resolves one mode. Unknown modes fail closed.
func V2ActivationRowFor(mode string) (V2ActivationRow, error) {
	if mode == "" {
		mode = V2Disabled
	}
	for _, row := range v2ActivationRows {
		if row.Mode == mode {
			return row, nil
		}
	}
	return V2ActivationRow{}, errors.New("unknown V2 orders activation mode")
}

// V2QueueSet is the coordinator/execution/verification split required by
// KTD1. Each name is a distinct Temporal queue; the execution and verification
// names default to the coordinator name with a suffix.
type V2QueueSet struct {
	Coordinator  string `json:"coordinator"`
	Execution    string `json:"execution"`
	Verification string `json:"verification"`
}

func (q V2QueueSet) All() []string {
	return []string{q.Coordinator, q.Execution, q.Verification}
}

// V2Queues derives and validates the three V2 queues from the order
// configuration. An empty V2 coordinator queue derives <orders.queue>-v2,
// matching the chart's <taskQueue>-v2 default; explicit names override the
// derived values. A disabled installation returns an empty set.
func (c Config) V2Queues() (V2QueueSet, error) {
	var queues V2QueueSet
	row, err := V2ActivationRowFor(c.Orders.V2Mode)
	if err != nil {
		return queues, err
	}
	if !row.Enabled {
		return queues, nil
	}
	o := c.Orders
	coordinator := o.V2Queue
	if coordinator == "" {
		coordinator = o.Queue + "-v2"
	}
	queues = V2QueueSet{Coordinator: coordinator, Execution: o.V2ExecutionQueue, Verification: o.V2VerificationQueue}
	if queues.Execution == "" {
		queues.Execution = queues.Coordinator + "-execution"
	}
	if queues.Verification == "" {
		queues.Verification = queues.Coordinator + "-verification"
	}
	for _, name := range queues.All() {
		if !orderName.MatchString(name) {
			return V2QueueSet{}, errors.New("invalid V2 order queue name")
		}
	}
	if queues.Coordinator == queues.Execution || queues.Coordinator == queues.Verification || queues.Execution == queues.Verification {
		return V2QueueSet{}, errors.New("colliding V2 order queues")
	}
	// A V1 worker appends -execution to its own queue, so both the base and
	// the derived name are reserved against every V2 queue.
	var reserved []string
	for _, name := range []string{o.Queue, c.Temporal.TaskQueue, c.Lifecycle.TaskQueue} {
		if name == "" {
			continue
		}
		reserved = append(reserved, name, name+"-execution")
	}
	for _, name := range queues.All() {
		if slices.Contains(reserved, name) {
			return V2QueueSet{}, errors.New("colliding V2 order queue with a factory, lifecycle or V1 order queue")
		}
	}
	return queues, nil
}

// ValidateV2Activation checks the activation row and the requirements every
// enabled row shares: enrollment, policy, trust roots and three distinct
// queues. A disabled or empty mode is valid and leaves V2 inactive.
func (c Config) ValidateV2Activation() error {
	row, err := V2ActivationRowFor(c.Orders.V2Mode)
	if err != nil {
		return err
	}
	if !row.Enabled {
		return nil
	}
	o := c.Orders
	if len(o.Repositories) == 0 || o.PolicyFile == "" || o.PublicKey == "" ||
		!filepath.IsAbs(o.Root) || !filepath.IsAbs(o.AuditRoot) || o.Root == o.AuditRoot {
		return errors.New("V2 orders enabled without enrollment, policy or independent trust roots")
	}
	if o.V2ProfileFile != "" {
		if _, profileErr := LoadOrderV2Profile(o.V2ProfileFile); profileErr != nil {
			return profileErr
		}
	}
	if err = validateV2CommandSocket(o.V2CommandSocket); err != nil {
		return err
	}
	if err = validateV2AdmissionSocket(o.V2AdmissionSocket); err != nil {
		return err
	}
	_, err = c.V2Queues()
	return err
}

// V2 worker roles. Staging and guest creation are separate site services and
// never receive a journal worker role; the chart documents that boundary.
const (
	V2RoleCoordinator  = "coordinator"
	V2RoleExecution    = "execution"
	V2RoleVerification = "verification"
)

// ── activation capabilities ─────────────────────────────────────────────────

// V2ActivationCapability names one runtime effect that an activation row
// permits or refuses. Worker wiring, admission and the coordinator activities
// all consult the same matrix so shadow, protected and drain differ by an
// explicit capability rather than a nil seam.
type V2ActivationCapability string

const (
	V2CapabilityNewOrder         V2ActivationCapability = "new-order"
	V2CapabilityPlanning         V2ActivationCapability = "planning-draft"
	V2CapabilityProtectedAttempt V2ActivationCapability = "protected-attempt"
	V2CapabilityQualification    V2ActivationCapability = "qualification"
	V2CapabilityTrial            V2ActivationCapability = "trial"
	V2CapabilityGuestCreation    V2ActivationCapability = "guest-creation"
	V2CapabilityDecision         V2ActivationCapability = "decision"
	V2CapabilityCleanup          V2ActivationCapability = "cleanup"
	V2CapabilityCancellation     V2ActivationCapability = "cancellation"
	V2CapabilityReconciliation   V2ActivationCapability = "reconciliation"
	V2CapabilityTrialRetirement  V2ActivationCapability = "trial-retirement"
	V2CapabilitySettlement       V2ActivationCapability = "settlement"
	V2CapabilityExport           V2ActivationCapability = "export"
)

// ErrV2ActivationRefused marks a mode-aware refusal: the activation row does
// not permit the requested effect. It is distinct from an unavailable seam.
var ErrV2ActivationRefused = errors.New("V2 activation refuses this effect")

// V2ActivationCapabilities is the resolved runtime matrix for one mode.
type V2ActivationCapabilities struct {
	Mode    string
	allowed map[V2ActivationCapability]bool
}

// V2ActivationCapabilitiesFor resolves the activation mode into explicit
// capabilities. Unknown modes fail closed.
func V2ActivationCapabilitiesFor(mode string) (V2ActivationCapabilities, error) {
	row, err := V2ActivationRowFor(mode)
	if err != nil {
		return V2ActivationCapabilities{}, err
	}
	caps := V2ActivationCapabilities{Mode: row.Mode, allowed: map[V2ActivationCapability]bool{}}
	add := func(items ...V2ActivationCapability) {
		for _, item := range items {
			caps.allowed[item] = true
		}
	}
	switch row.Mode {
	case V2Shadow:
		// Shadow permits planning and draft work only. It explicitly refuses
		// protected attempts, qualification, trials and guest creation.
		add(V2CapabilityNewOrder, V2CapabilityPlanning, V2CapabilityDecision,
			V2CapabilityCleanup, V2CapabilityCancellation, V2CapabilityReconciliation,
			V2CapabilityTrialRetirement, V2CapabilitySettlement, V2CapabilityExport)
	case V2Protected:
		add(V2CapabilityNewOrder, V2CapabilityPlanning, V2CapabilityProtectedAttempt,
			V2CapabilityQualification, V2CapabilityTrial, V2CapabilityGuestCreation,
			V2CapabilityDecision, V2CapabilityCleanup, V2CapabilityCancellation,
			V2CapabilityReconciliation, V2CapabilityTrialRetirement,
			V2CapabilitySettlement, V2CapabilityExport)
	case V2Drain:
		// Drain refuses new orders, attempts, qualification, trials and guest
		// creation while still serving decisions, cleanup, cancellation,
		// reconciliation, trial retirement, settlement and exports.
		add(V2CapabilityDecision, V2CapabilityCleanup, V2CapabilityCancellation,
			V2CapabilityReconciliation, V2CapabilityTrialRetirement,
			V2CapabilitySettlement, V2CapabilityExport)
	}
	return caps, nil
}

// Allows reports whether the mode permits one effect.
func (c V2ActivationCapabilities) Allows(capability V2ActivationCapability) bool {
	return c.allowed[capability]
}

// Require returns ErrV2ActivationRefused when the mode does not permit one
// effect. Callers use it instead of treating a nil seam as the mode behavior.
func (c V2ActivationCapabilities) Require(capability V2ActivationCapability) error {
	if c.allowed[capability] {
		return nil
	}
	return fmt.Errorf("%w: %s mode does not permit %s", ErrV2ActivationRefused, c.Mode, capability)
}

// ActivationCapabilities resolves the capabilities of the desk's activation
// row. A nil desk fails closed.
func (d *V2Desk) ActivationCapabilities() (V2ActivationCapabilities, error) {
	if d == nil {
		return V2ActivationCapabilities{}, errors.New("V2 desk is unavailable")
	}
	return V2ActivationCapabilitiesFor(d.cfg.Orders.V2Mode)
}

// ValidateV2Worker checks one role's activation, queues and credential split.
// The coordinator signs journal transitions and needs the journal key and any
// permission input kept separate. Execution must not carry the signing key or
// the permission token, so a stolen worker configuration cannot act as the
// coordinator or read human permissions. Verification additionally rejects
// journal, permission, model/harness, gateway/proof and policy authority.
func (c Config) ValidateV2Worker(role string) error {
	row, err := V2ActivationRowFor(c.Orders.V2Mode)
	if err != nil {
		return err
	}
	if !row.Enabled {
		return errors.New("V2 work orders are disabled")
	}
	switch role {
	case V2RoleCoordinator:
		if err = c.ValidateV2Activation(); err != nil {
			return err
		}
	case V2RoleExecution:
		// The execution role is a journal-free Temporal worker that registers
		// only V2AttemptWorkflow. It carries Temporal and its V2 role config;
		// policy, trust roots, journal/auth credentials, the profile, model
		// pins and private coordinator sockets stay on the coordinator or
		// verification role.
		if err = c.validateV2ExecutionWorker(); err != nil {
			return err
		}
	case V2RoleVerification:
		// The verification role is journal-free and credential-free. Its
		// dedicated role config/profile lands with the verification worker;
		// until then validate the activation row and queue split it does use.
		if _, err = c.V2Queues(); err != nil {
			return err
		}
	default:
		return errors.New("unknown V2 worker role")
	}
	switch role {
	case V2RoleCoordinator:
		if strings.TrimSpace(c.Orders.KeyFile) == "" {
			return errors.New("V2 coordinator needs the journal signing key")
		}
		if c.Orders.KeyFile == c.Orders.PermissionTokenFile || c.Orders.KeyFile == c.Orders.PublicKey ||
			(c.Orders.PermissionTokenFile != "" && c.Orders.PermissionTokenFile == c.Orders.PublicKey) {
			return errors.New("V2 worker credential files must stay separate")
		}
		if err = c.validateV2WorkerPreflight(V2RoleCoordinator); err != nil {
			return err
		}
	case V2RoleExecution:
		// Already validated by validateV2ExecutionWorker above.
	case V2RoleVerification:
		// The verification worker loads only its dedicated credential-free
		// role configuration and shared read-only profile. Every shared
		// credential, policy, model/harness, gateway/proof, journal root,
		// lifecycle, forge or delivery field is rejected before a poller is
		// registered.
		if _, _, err = c.LoadV2VerificationRole(); err != nil {
			return err
		}
	}
	return nil
}

// validateV2ExecutionWorker enforces the journal-free execution role boundary.
// The execution worker never opens a V2 desk, derives an order project or
// holds policy, trust-root, profile, signing, permission, model or private
// socket material.
func (c Config) validateV2ExecutionWorker() error {
	o := c.Orders
	if o.KeyFile != "" || o.PermissionTokenFile != "" || o.PublicKey != "" {
		return errors.New("V2 execution must not carry signing, permission or trust credentials")
	}
	if o.PolicyFile != "" || o.Root != "" || o.AuditRoot != "" || len(o.Repositories) != 0 || o.V2ProfileFile != "" {
		return errors.New("V2 execution must not carry policy, journal, enrollment or profile authority")
	}
	if o.V2CommandSocket != "" || o.V2AdmissionSocket != "" || o.V2TrialSocket != "" || o.V2TrialRelay != "" {
		return errors.New("V2 execution must not carry coordinator sockets or relay configuration")
	}
	if o.V2VerificationConfigFile != "" || o.V2VerificationInputDir != "" || o.V2VerificationOutputDir != "" {
		return errors.New("V2 execution must not carry verification role configuration or staging paths")
	}
	if o.Mode != "" && o.Mode != "disabled" {
		return errors.New("V2 execution must not carry V1 order authority")
	}
	if len(c.Harnesses) != 0 || len(c.Models) != 0 || c.Cube.APIURL != "" || c.Cube.APIKey != "" ||
		c.Cube.TemplateID != "" || c.Cube.ProxyNodeIP != "" || c.Cube.ProxyPortHTTP != 0 || c.Cube.ProxyScheme != "" ||
		c.Cube.SandboxDomain != "" {
		return errors.New("V2 execution must not carry model, harness or Cube provider authority")
	}
	if c.Forge.Enabled || c.ForgeConnector.Enabled || c.ForgeConnector.GitHub.Enabled || c.ForgeConnector.CI.Enabled ||
		c.ForgeConnector.Outbox.Enabled || c.ForgeConnector.MergeExecutor.Enabled || c.ForgeConnector.RepositorySlug != "" {
		return errors.New("V2 execution must not carry forge or delivery authority")
	}
	if c.Lifecycle.Enabled || c.Evidence.Enabled || c.Evidence.SigningKeyFile != "" ||
		len(c.Evidence.PublicKeyFiles) != 0 || c.Evidence.VerificationKeyFile != "" {
		return errors.New("V2 execution must not carry lifecycle or evidence authority")
	}
	if c.Identity.Enabled || c.Identity.OperatorTokenFile != "" || c.Identity.PipelineTokenFile != "" ||
		c.Identity.ReadOnlyTokenFile != "" || c.Identity.AutomationSponsor != "" {
		return errors.New("V2 execution must not carry identity credentials")
	}
	if c.Chat.Teams.Enabled || c.Chat.Teams.CredentialFile != "" || c.Chat.Teams.InboundCredentialFile != "" ||
		c.Chat.Teams.SigningKeyFile != "" || c.Chat.Teams.LinksFile != "" {
		return errors.New("V2 execution must not carry gateway credentials")
	}
	for name, target := range c.Deploy {
		if target.Enabled || target.TokenFile != "" {
			return fmt.Errorf("V2 execution must not carry deploy authority (%s)", name)
		}
	}
	if c.Intake.Enabled || c.Intake.KeyFile != "" || c.Intake.Model != "" || c.Intake.ProgramPath != "" {
		return errors.New("V2 execution must not carry intake authority")
	}
	if _, err := c.V2Queues(); err != nil {
		return err
	}
	return nil
}

// validateV2WorkerPreflight checks the durable roots, policy, trust root and
// credential files a coordinator or execution worker needs before it registers
// a Temporal poller. Missing, world-readable or short credential files fail
// here instead of after a worker has polled.
func (c Config) validateV2WorkerPreflight(role string) error {
	if err := validateV2OrdersFor(c, role == V2RoleCoordinator); err != nil {
		return err
	}
	if err := validateV2OrderRoots(c); err != nil {
		return err
	}
	raw, err := secretfile.Read(c.Orders.PolicyFile, 2<<20)
	if err != nil {
		return errors.New("V2 worker policy file is unavailable")
	}
	var policy OrderPolicy
	if err = decodeOrder(raw, &policy); err != nil {
		return fmt.Errorf("order policy: %w", err)
	}
	if !orderName.MatchString(policy.Project) || len(policy.Teams) == 0 {
		return errors.New("missing project or planning team registry")
	}
	keys, err := evidence.LoadPublicKeys(c.Orders.PublicKey)
	if err != nil || len(keys) != 1 {
		return errors.New("need exactly one trusted order public key")
	}
	if c.Orders.V2ProfileFile != "" {
		profile, profileErr := LoadOrderV2Profile(c.Orders.V2ProfileFile)
		if profileErr != nil {
			return profileErr
		}
		if err = profile.ValidateAgainstPolicy(policy, c); err != nil {
			return fmt.Errorf("V2 profile: %w", err)
		}
	}
	if role == V2RoleCoordinator {
		if _, err = evidence.LoadSigningKey(c.Orders.KeyFile); err != nil {
			return errors.New("V2 coordinator journal signing key is unusable")
		}
		if c.Orders.PermissionTokenFile != "" {
			token, tokenErr := secretfile.Read(c.Orders.PermissionTokenFile, 1<<20)
			if tokenErr != nil {
				return errors.New("V2 coordinator permission token file is unusable")
			}
			if !httpsecurity.ValidServiceToken(strings.TrimSpace(string(token))) {
				return fmt.Errorf("V2 coordinator permission token is too short; need at least %d characters", httpsecurity.ServiceTokenMinLength)
			}
		}
	}
	return nil
}

// ── V2 health ───────────────────────────────────────────────────────────────

// V2HealthSchema versions the private operator health record.
const V2HealthSchema = "esf/order/health/v2"

// V2 health alert codes. Each code names one actionable failure so an alert
// manager can route it without reading private order content.
const (
	V2AlertActivationInvalid   = "activation_invalid"
	V2AlertInventoryMismatch   = "inventory_mismatch"
	V2AlertHeld                = "held"
	V2AlertStale               = "stale"
	V2AlertDecisionUnfilled    = "decision_unfilled"
	V2AlertDecisionOverdue     = "decision_overdue"
	V2AlertDecisionBlocked     = "decision_blocked"
	V2AlertDecisionStateBad    = "decision_state_invalid"
	V2AlertNotificationDropped = "notification_dropped"
	V2AlertCorrectionPending   = "correction_pending"
	V2AlertGrantMissing        = "grant_missing"
	V2AlertAuthorityExpired    = "authority_expired"
	V2AlertAuthorityExpiring   = "authority_expiring"
	V2AlertDispatchMissing     = "dispatch_missing"
	V2AlertStaleDispatch       = "stale_dispatch"
	V2AlertBudgetUnavailable   = "budget_unavailable"
	V2AlertBudgetUnbalanced    = "budget_unbalanced"
	V2AlertBudgetExhausted     = "budget_exhausted"
	V2AlertChargesUnknown      = "charges_unknown"
	V2AlertOrphanLease         = "orphan_lease"
	V2AlertObserverStalled     = "observer_stalled"
	V2AlertCreationStalled     = "creation_stalled"
	V2AlertGuestUnknown        = "guest_inventory_unavailable"
	V2AlertOrphanGuest         = "orphan_guest"
	V2AlertGuestMissing        = "guest_missing"

	// Restore and rollback codes.
	V2AlertMissingOrder    = "missing_order"
	V2AlertOrderUnreadable = "order_unreadable"
	V2AlertOlderDecision   = "older_decision"
	V2AlertOlderGrant      = "older_grant"
	V2AlertAnchorMismatch  = "anchor_mismatch"
	V2AlertBalanceMismatch = "balance_mismatch"
)

// V2Health is a private polling result for one V2 order. It deliberately omits
// order and subject identifiers, people, prompts, account names, leases,
// guests and raw evidence; counts and codes are enough to alert and to point
// an operator at the private record.
type V2Health struct {
	Schema            string    `json:"schema"`
	Mode              string    `json:"mode"`
	Stage             string    `json:"stage"`
	Updated           time.Time `json:"updated"`
	Anchored          bool      `json:"anchored"`
	AuthorityEnds     time.Time `json:"authority_ends,omitempty"`
	AvailableMicros   int64     `json:"available_micros"`
	OpenReservations  int       `json:"open_reservations"`
	OpenClaims        int       `json:"open_claims"`
	OpenDecisions     int       `json:"open_decisions"`
	PendingDeliveries int       `json:"pending_deliveries"`
	OwnedGuests       int       `json:"owned_guests"`
	Alerts            []string  `json:"alerts"`
}

// Healthy reports whether the probe found no alert.
func (h V2Health) Healthy() bool { return len(h.Alerts) == 0 }

// V2HealthQuery names the read-only sources and thresholds for one probe.
// Guests is optional. When it is nil and the order holds guest claims, the
// probe reports guest_inventory_unavailable instead of assuming clean cleanup.
type V2HealthQuery struct {
	StaleAfter      time.Duration
	AuthorityWindow time.Duration
	Guests          func() ([]sandbox.Info, error)
}

func v2HealthSet() map[string]bool { return map[string]bool{} }

func v2HealthAlerts(set map[string]bool) []string {
	alerts := make([]string, 0, len(set))
	for code := range set {
		alerts = append(alerts, code)
	}
	slices.Sort(alerts)
	return alerts
}

// HealthV2 reports the durable state of one V2 order without exposing private
// content. An unreadable or unknown order fails; every other unverifiable
// source becomes a distinct alert instead of a clean result.
func (d *V2Desk) HealthV2(id string, query V2HealthQuery) (V2Health, error) {
	var h V2Health
	if d == nil || !orderName.MatchString(id) || query.StaleAfter <= 0 {
		return h, errors.New("cannot establish V2 work order health")
	}
	order, _, err := d.Load(id)
	if err != nil {
		return h, errors.New("cannot establish V2 work order health")
	}
	now := d.Now()
	h = V2Health{Schema: V2HealthSchema, Stage: order.Stage, Updated: order.Updated, AuthorityEnds: order.Expires, Alerts: []string{}}
	alerts := v2HealthSet()
	alert := func(code string) { alerts[code] = true }

	row, err := V2ActivationRowFor(d.cfg.Orders.V2Mode)
	if err != nil {
		alert(V2AlertActivationInvalid)
	} else {
		h.Mode = row.Mode
	}
	if _, err = d.Locate(id); err != nil {
		alert(V2AlertInventoryMismatch)
	} else {
		h.Anchored = true
	}
	terminal := oneOf(order.Stage, V2StageAccepted, V2StageRejected, V2StageCancelled)
	if order.Hold != "" && !terminal {
		alert(V2AlertHeld)
	}
	if !terminal && (order.Updated.After(now) || now.Sub(order.Updated) >= query.StaleAfter) {
		alert(V2AlertStale)
	}
	window := query.AuthorityWindow
	if window <= 0 {
		window = query.StaleAfter
	}
	if !terminal && !order.Expires.IsZero() {
		switch {
		case !now.Before(order.Expires):
			alert(V2AlertAuthorityExpired)
		case order.Expires.Sub(now) <= window:
			alert(V2AlertAuthorityExpiring)
		}
	}

	// Budget: read the verified project balance without taking the admission
	// lock, so a read-only audit mount can still serve the probe.
	policy, budgetErr := d.BudgetPolicy()
	if budgetErr == nil {
		var status V2BudgetStatus
		status, _, budgetErr = d.budgetSnapshotLocked(policy)
		if budgetErr == nil {
			h.AvailableMicros = status.AvailableMicros
			if !status.Balanced() {
				alert(V2AlertBudgetUnbalanced)
			}
			if !terminal && status.AvailableMicros <= 0 {
				alert(V2AlertBudgetExhausted)
			}
		}
	}
	if budgetErr != nil {
		alert(V2AlertBudgetUnavailable)
	}
	orderBudget, chargesErr := v2OrderBudget(&order)
	if chargesErr != nil {
		alert(V2AlertChargesUnknown)
		orderBudget = V2OrderBudget{}
	}
	v2HealthCharges(now, query.StaleAfter, orderBudget, &h, alert)

	// Decisions and delivery.
	decisions, decisionErr := d.V2DecisionStatusFor(id)
	if decisionErr != nil {
		alert(V2AlertDecisionStateBad)
	} else {
		v2HealthDecisions(now, query.StaleAfter, window, terminal, decisions, &h, alert)
	}

	// Guest ownership. A provider that cannot attribute guests must not read as
	// clean when the order holds a guest or an open claim.
	if query.Guests != nil {
		infos, guestErr := query.Guests()
		if guestErr != nil {
			alert(V2AlertGuestUnknown)
		} else {
			v2HealthGuests(id, infos, orderBudget, &h, alert)
		}
	} else if len(orderBudget.Claims) > 0 || oneOf(order.Stage, V2StageRunning, V2StageTrial) {
		alert(V2AlertGuestUnknown)
	}

	h.Alerts = v2HealthAlerts(alerts)
	return h, nil
}

// v2HealthCharges reports funded effects that the coordinator cannot account
// for: an effect with no first-use right, a stale right, a lost lease, or a
// metering boundary that stopped advancing.
func v2HealthCharges(now time.Time, staleAfter time.Duration, budget V2OrderBudget, h *V2Health, alert func(string)) {
	open := map[string]V2Reservation{}
	for effect, reservation := range budget.Reservations {
		switch reservation.Status {
		case V2ReservationOpen:
			h.OpenReservations++
			open[effect] = reservation
		case V2ReservationSettled:
		default:
			alert(V2AlertChargesUnknown)
		}
	}
	for _, claim := range budget.Claims {
		reservation, ok := budget.Reservations[claim.EffectID]
		if !ok || claim.Lease != reservation.Lease {
			alert(V2AlertOrphanLease)
			continue
		}
		if claim.Status != V2FirstUseClosed {
			h.OpenClaims++
		}
		if reservation.Status == V2ReservationSettled && claim.Status != V2FirstUseClosed {
			alert(V2AlertOrphanLease)
		}
		age := v2ClaimAge(now, claim)
		if age < staleAfter {
			continue
		}
		switch claim.Status {
		case V2FirstUseClaimed, V2FirstUseInFlight:
			if claim.Kind == V2ClaimMetering {
				alert(V2AlertObserverStalled)
			} else {
				alert(V2AlertCreationStalled)
			}
		case V2FirstUseStarted:
			// A started metering right without a final settlement is the
			// observer's unresolved use, not proof of a clean charge.
			if reservation.Status == V2ReservationOpen {
				alert(V2AlertObserverStalled)
			}
		}
	}
	for effect, reservation := range open {
		if now.Sub(reservation.At) < staleAfter {
			continue
		}
		creation, hasCreation := budget.Claims[V2ClaimCreation+"/"+effect]
		_, hasMetering := budget.Claims[V2ClaimMetering+"/"+effect]
		switch {
		case !hasCreation && !hasMetering:
			alert(V2AlertChargesUnknown)
		case hasCreation && creation.Status == V2FirstUseClosed && !hasMetering:
			alert(V2AlertChargesUnknown)
		case reservation.CubeID != "" && !hasMetering:
			alert(V2AlertObserverStalled)
		}
	}
}

func v2ClaimAge(now time.Time, claim V2FirstUseClaim) time.Duration {
	for _, at := range []time.Time{claim.StartedAt, claim.BegunAt, claim.ClaimedAt} {
		if !at.IsZero() {
			return now.Sub(at)
		}
	}
	return 0
}

// v2HealthDecisions reports pending human work, delivery failures, authority
// expiry and a start request that never advanced.
func v2HealthDecisions(now time.Time, staleAfter, window time.Duration, terminal bool, decisions V2DecisionStatus, h *V2Health, alert func(string)) {
	h.OpenDecisions = len(decisions.Opens)
	for _, open := range decisions.Opens {
		if !open.Opened.IsZero() && now.Sub(open.Opened) >= staleAfter {
			alert(V2AlertDecisionUnfilled)
		}
	}
	for _, correction := range decisions.Corrections {
		if correction.Pending {
			alert(V2AlertCorrectionPending)
		}
	}
	assignments := map[string]V2Assignment{}
	for _, assignment := range decisions.Assignments {
		assignments[assignment.ID] = assignment
		if assignment.Blocked != "" {
			alert(V2AlertDecisionBlocked)
		}
	}
	unresolved := func(id string) bool {
		assignment, ok := assignments[id]
		return ok && !assignment.Resolved && assignment.Retired == "" && assignment.Blocked == ""
	}
	notificationWindow := min(staleAfter, chat.DefaultReplayWindow)
	for _, delivery := range decisions.Deliveries {
		if _, ok := assignments[delivery.Assignment]; !ok {
			alert(V2AlertDecisionStateBad)
			continue
		}
		if delivery.Retired != "" || !unresolved(delivery.Assignment) {
			continue
		}
		h.PendingDeliveries++
		if delivery.Acknowledged.IsZero() {
			if !delivery.IssuedAt.IsZero() && now.Sub(delivery.IssuedAt) >= notificationWindow {
				alert(V2AlertNotificationDropped)
			}
		}
		if !delivery.Deadline.IsZero() && now.After(delivery.Deadline) {
			alert(V2AlertDecisionOverdue)
		}
	}
	if !terminal && len(decisions.Grants) == 0 &&
		oneOf(decisions.Stage, V2StageApproved, V2StageRunning, V2StageVerified, V2StageTrial, V2StageReview) {
		alert(V2AlertGrantMissing)
	}
	for _, grant := range decisions.Grants {
		switch {
		case !now.Before(grant.Expires):
			alert(V2AlertAuthorityExpired)
		case grant.Expires.Sub(now) <= window:
			alert(V2AlertAuthorityExpiring)
		}
	}
	if !terminal && oneOf(decisions.Stage, V2StageApproved, V2StageRunning) && len(decisions.Dispatch) == 0 {
		alert(V2AlertDispatchMissing)
	}
	for _, dispatch := range decisions.Dispatch {
		if dispatch.Status != "started" && !dispatch.At.IsZero() && now.Sub(dispatch.At) >= staleAfter {
			alert(V2AlertStaleDispatch)
		}
	}
}

// v2HealthGuests compares the provider's owned guests with the durable claims.
// A guest is orphaned when no live creation claim binds it; a live claim whose
// guest is absent is reported separately so cleanup is never assumed.
func v2HealthGuests(id string, infos []sandbox.Info, budget V2OrderBudget, h *V2Health, alert func(string)) {
	owned := map[string]sandbox.Info{}
	for _, info := range infos {
		if info.Metadata == nil || info.Metadata[v2MetadataOrigin] != v2OriginV2 || info.Metadata[v2MetadataOrder] != id {
			continue
		}
		owned[info.ID] = info
		claim, ok := budget.Claims[V2ClaimCreation+"/"+info.Metadata[v2MetadataEffect]]
		if !ok || claim.Status == V2FirstUseClosed || (claim.GuestID != "" && claim.GuestID != info.ID) {
			alert(V2AlertOrphanGuest)
		}
	}
	h.OwnedGuests = len(owned)
	for _, claim := range budget.Claims {
		if claim.Kind != V2ClaimCreation || claim.Status == V2FirstUseClosed || claim.GuestID == "" {
			continue
		}
		if _, ok := owned[claim.GuestID]; !ok {
			alert(V2AlertGuestMissing)
		}
	}
}

// ── V2 rollback and restore check ───────────────────────────────────────────

// V2RestoreBaselineSchema versions the independently retained restore anchor.
const V2RestoreBaselineSchema = "esf/order/restore/baseline/v2"

// V2RestoreGrant is one grant the baseline certifies. A restored state that
// lost it is older than the independent checkpoint.
type V2RestoreGrant struct {
	SubjectDigest string    `json:"subject_digest"`
	Generation    uint64    `json:"generation"`
	ScopeRevision uint64    `json:"scope_revision"`
	Expires       time.Time `json:"expires"`
}

// V2RestoreOrder is one order's head and accounting facts at capture time.
type V2RestoreOrder struct {
	ID            string           `json:"id"`
	Sequence      uint64           `json:"sequence"`
	Digest        string           `json:"digest"`
	Stage         string           `json:"stage"`
	SettledMicros int64            `json:"settled_micros"`
	OpenMicros    int64            `json:"open_micros"`
	Grants        []V2RestoreGrant `json:"grants,omitempty"`
}

// V2RestoreBaseline is captured while the coordinator is fenced and stored
// outside both restored volumes. Admission must not resume until a restored
// pair contains every order, head, grant, balance and owned guest it records.
type V2RestoreBaseline struct {
	Schema        string           `json:"schema"`
	Project       string           `json:"project"`
	Captured      time.Time        `json:"captured"`
	Orders        []V2RestoreOrder `json:"orders"`
	SettledMicros int64            `json:"settled_micros"`
	OpenMicros    int64            `json:"open_micros"`
}

// V2RestoreReport is the admission decision for a restored pair. Missing
// orders and older decisions are counted and reported independently.
type V2RestoreReport struct {
	Schema             string    `json:"schema"`
	Project            string    `json:"project"`
	Captured           time.Time `json:"captured"`
	Orders             int       `json:"orders"`
	MissingOrders      int       `json:"missing_orders"`
	OlderDecisions     int       `json:"older_decisions"`
	BalanceMismatch    bool      `json:"balance_mismatch"`
	OwnedGuests        int       `json:"owned_guests"`
	UnattributedGuests int       `json:"unattributed_guests"`
	Alerts             []string  `json:"alerts"`
}

// Safe reports whether admission may resume. A clean report still requires the
// operator's separate permission, storage and network checks.
func (r V2RestoreReport) Safe() bool { return len(r.Alerts) == 0 }

// RestoreBaseline captures the current verified state for later comparison. It
// takes no write lock: run it after fencing the coordinator and store the
// result outside the restored volumes.
func (d *V2Desk) RestoreBaseline() (V2RestoreBaseline, error) {
	var baseline V2RestoreBaseline
	if d == nil || !orderName.MatchString(d.policy.Project) {
		return baseline, errors.New("cannot capture V2 restore baseline")
	}
	policy, err := d.BudgetPolicy()
	if err != nil {
		return baseline, err
	}
	status, rows, err := d.budgetSnapshotLocked(policy)
	if err != nil {
		return baseline, err
	}
	baseline = V2RestoreBaseline{
		Schema: V2RestoreBaselineSchema, Project: d.policy.Project, Captured: d.Now(),
		Orders: []V2RestoreOrder{}, SettledMicros: status.SettledMicros, OpenMicros: status.OpenMicros,
	}
	ids := make([]string, 0, len(rows))
	for id := range rows {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	for _, id := range ids {
		row := rows[id]
		order, seq, err := d.Load(id)
		if err != nil {
			return V2RestoreBaseline{}, err
		}
		_, digest, err := d.journal.head(id)
		if err != nil {
			return V2RestoreBaseline{}, err
		}
		open, _, err := row.Budget.openMicros()
		if err != nil {
			return V2RestoreBaseline{}, err
		}
		anchor := V2RestoreOrder{
			ID: id, Sequence: seq, Digest: digest, Stage: order.Stage,
			SettledMicros: row.Budget.SettledMicros, OpenMicros: open,
		}
		decisions, err := d.V2DecisionStatusFor(id)
		if err != nil {
			return V2RestoreBaseline{}, err
		}
		for _, grant := range decisions.Grants {
			anchor.Grants = append(anchor.Grants, V2RestoreGrant{
				SubjectDigest: grant.SubjectDigest, Generation: grant.Generation,
				ScopeRevision: grant.ScopeRevision, Expires: grant.Expires,
			})
		}
		slices.SortFunc(anchor.Grants, func(a, b V2RestoreGrant) int {
			return strings.Compare(a.SubjectDigest, b.SubjectDigest)
		})
		baseline.Orders = append(baseline.Orders, anchor)
	}
	return baseline, nil
}

// CheckRestore compares the restored pair against an independently retained
// baseline. It never repairs state: every mismatch is an alert, and admission
// stays blocked until an operator reconciles it.
func (d *V2Desk) CheckRestore(baseline V2RestoreBaseline, guests func() ([]sandbox.Info, error)) (V2RestoreReport, error) {
	var report V2RestoreReport
	if d == nil || baseline.Schema != V2RestoreBaselineSchema || baseline.Project != d.policy.Project || len(baseline.Orders) > 1<<20 {
		return report, errors.New("invalid V2 restore baseline")
	}
	report = V2RestoreReport{Schema: "esf/order/restore/report/v2", Project: d.policy.Project, Captured: baseline.Captured, Alerts: []string{}}
	alerts := v2HealthSet()
	alert := func(code string) { alerts[code] = true }

	if err := d.verifyV2Anchors(); err != nil {
		alert(V2AlertInventoryMismatch)
	}
	orders := slices.Clone(baseline.Orders)
	slices.SortFunc(orders, func(a, b V2RestoreOrder) int { return strings.Compare(a.ID, b.ID) })
	current := map[string]V2RestoreOrder{}
	for _, anchor := range orders {
		if !orderName.MatchString(anchor.ID) {
			return V2RestoreReport{}, errors.New("invalid V2 restore baseline order")
		}
		if _, err := os.Stat(filepath.Join(d.journal.root, anchor.ID)); errors.Is(err, os.ErrNotExist) {
			report.MissingOrders++
			alert(V2AlertMissingOrder)
			continue
		}
		var order V2Order
		seq, err := d.journal.load(anchor.ID, &order)
		if err != nil {
			alert(V2AlertOrderUnreadable)
			continue
		}
		_, digest, err := d.journal.head(anchor.ID)
		if err != nil {
			alert(V2AlertOrderUnreadable)
			continue
		}
		report.Orders++
		older := false
		if seq < anchor.Sequence {
			older = true
			alert(V2AlertOlderDecision)
		} else if seq == anchor.Sequence && digest != anchor.Digest {
			alert(V2AlertAnchorMismatch)
		}
		if _, err = d.Locate(anchor.ID); err != nil {
			alert(V2AlertInventoryMismatch)
		}
		budget, err := v2OrderBudget(&order)
		if err != nil {
			alert(V2AlertChargesUnknown)
			continue
		}
		open, _, err := budget.openMicros()
		if err != nil {
			alert(V2AlertChargesUnknown)
			continue
		}
		switch {
		case seq == anchor.Sequence && (budget.SettledMicros != anchor.SettledMicros || open != anchor.OpenMicros):
			report.BalanceMismatch = true
			alert(V2AlertBalanceMismatch)
		case budget.SettledMicros < anchor.SettledMicros:
			report.BalanceMismatch = true
			alert(V2AlertBalanceMismatch)
		}
		decisions, err := d.V2DecisionStatusFor(anchor.ID)
		if err != nil {
			alert(V2AlertDecisionStateBad)
			continue
		}
		grants := map[string]V2Grant{}
		for _, grant := range decisions.Grants {
			grants[grant.SubjectDigest] = grant
		}
		for _, want := range anchor.Grants {
			got, ok := grants[want.SubjectDigest]
			if !ok || got.Generation != want.Generation || got.ScopeRevision != want.ScopeRevision {
				older = true
				alert(V2AlertOlderGrant)
			}
		}
		if older {
			report.OlderDecisions++
		}
		current[anchor.ID] = V2RestoreOrder{ID: anchor.ID, Sequence: seq, Digest: digest, Stage: order.Stage, SettledMicros: budget.SettledMicros, OpenMicros: open}
	}
	policy, err := d.BudgetPolicy()
	if err != nil {
		alert(V2AlertBudgetUnavailable)
	} else {
		status, _, err := d.budgetSnapshotLocked(policy)
		if err != nil {
			alert(V2AlertBudgetUnavailable)
		} else {
			if !status.Balanced() {
				alert(V2AlertBudgetUnbalanced)
			}
			if status.SettledMicros < baseline.SettledMicros {
				report.BalanceMismatch = true
				alert(V2AlertBalanceMismatch)
			}
		}
	}
	// A bound opening balance that no longer reconciles (mismatched account,
	// stale evidence or unreadable bytes) keeps admission closed on a restored
	// pair even when the ledger itself cannot be summed.
	if cutover, cutErr := d.CutoverStatus(); cutErr != nil ||
		cutover.State == V2CutoverStateMismatched || cutover.State == V2CutoverStateStale ||
		cutover.State == V2CutoverStateInvalid || cutover.Bound && !cutover.Valid {
		report.BalanceMismatch = true
		alert(V2AlertBalanceMismatch)
	}
	if err := d.checkRestoreGuests(current, guests, &report, alert); err != nil {
		alert(V2AlertGuestUnknown)
	}
	report.Alerts = v2HealthAlerts(alerts)
	return report, nil
}

// checkRestoreGuests verifies that every provider guest is attributed to a live
// claim and that no live claim lost its guest. Attribution unknown is kept
// separate from a leak.
func (d *V2Desk) checkRestoreGuests(current map[string]V2RestoreOrder, guests func() ([]sandbox.Info, error), report *V2RestoreReport, alert func(string)) error {
	if guests == nil {
		alert(V2AlertGuestUnknown)
		return nil
	}
	infos, err := guests()
	if err != nil {
		return err
	}
	owned := map[string]sandbox.Info{}
	for _, info := range infos {
		if info.Metadata == nil || info.Metadata[v2MetadataOrigin] != v2OriginV2 {
			continue
		}
		owned[info.ID] = info
		orderID := info.Metadata[v2MetadataOrder]
		order, _, err := d.Load(orderID)
		if err != nil {
			report.UnattributedGuests++
			alert(V2AlertOrphanGuest)
			continue
		}
		budget, err := v2OrderBudget(&order)
		if err != nil {
			report.UnattributedGuests++
			alert(V2AlertGuestUnknown)
			continue
		}
		claim, ok := budget.Claims[V2ClaimCreation+"/"+info.Metadata[v2MetadataEffect]]
		if !ok || claim.Status == V2FirstUseClosed || (claim.GuestID != "" && claim.GuestID != info.ID) {
			report.UnattributedGuests++
			alert(V2AlertOrphanGuest)
		}
	}
	// A live claim whose guest is absent must be reported too: cleanup cannot
	// be inferred from an empty provider list. Scan every journal order so an
	// order created after the baseline is still accounted for.
	orderIDs := make([]string, 0, len(current))
	for orderID := range current {
		orderIDs = append(orderIDs, orderID)
	}
	if entries, err := os.ReadDir(d.journal.root); err == nil {
		for _, entry := range entries {
			if entry.IsDir() {
				orderIDs = append(orderIDs, entry.Name())
			}
		}
	}
	slices.Sort(orderIDs)
	orderIDs = slices.Compact(orderIDs)
	for _, orderID := range orderIDs {
		order, _, err := d.Load(orderID)
		if err != nil {
			alert(V2AlertGuestUnknown)
			continue
		}
		budget, err := v2OrderBudget(&order)
		if err != nil {
			alert(V2AlertGuestUnknown)
			continue
		}
		for _, claim := range budget.Claims {
			if claim.Kind != V2ClaimCreation || claim.Status == V2FirstUseClosed || claim.GuestID == "" {
				continue
			}
			if _, ok := owned[claim.GuestID]; !ok {
				alert(V2AlertGuestMissing)
			}
		}
	}
	report.OwnedGuests = len(owned)
	return nil
}
