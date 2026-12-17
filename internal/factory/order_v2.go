package factory

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/mitkox/esf/internal/evidence"
	"github.com/mitkox/esf/internal/secretfile"
)

// The V2 work order is a separate record type with its own storage directory
// and signature domain. V1 readers must never be able to open a V2 journal,
// and V2 must never reinterpret a V1 history.
const (
	V2Schema        = "esf/order/v2"
	V2Inventory     = "esf/order/inventory/v2"
	v2JournalDomain = "esf/order/journal/v2\x00"

	v2BlobMax      = 128 << 20
	v2UnitStateMax = 4 << 20
	v2RecordMax    = 32 << 20
)

// V2 activation is independent of the V1 order switch. The empty value keeps
// the existing installation on V1; the default installation stays inactive.
const (
	V2Disabled  = "disabled"
	V2Shadow    = "shadow"
	V2Protected = "protected"
	V2Drain     = "drain"
)

// The V2 phase list. Coordination and execution are separate workflow names;
// these stages are the durable journal states shared by both.
const (
	V2StageIntake      = "Intake"
	V2StageDraft       = "Draft"
	V2StageScopeReview = "ScopeReview"
	V2StageApproved    = "Approved"
	V2StageRunning     = "Running"
	V2StageHeld        = "Held"
	V2StageVerified    = "Verified"
	V2StageTrial       = "Trial"
	V2StageReview      = "Review"
	V2StageAccepted    = "Accepted"
	V2StageReturned    = "Returned"
	V2StageRejected    = "Rejected"
	V2StageCancelled   = "Cancelled"
)

var v2Stages = []string{
	V2StageIntake, V2StageDraft, V2StageScopeReview, V2StageApproved,
	V2StageRunning, V2StageHeld, V2StageVerified, V2StageTrial,
	V2StageReview, V2StageAccepted, V2StageReturned, V2StageRejected,
	V2StageCancelled,
}

var v2UnitKey = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

var (
	errV2Stale    = errors.New("stale V2 order transition")
	errV2Conflict = errors.New("conflicting V2 order record")
)

// V2Event is one authenticated intent. The caller computes Digest before the
// transition; the same bytes under the same event ID must recover the original
// receipt, while different bytes must fail.
type V2Event struct {
	Version   string          `json:"version"`
	ID        string          `json:"id"`
	Action    string          `json:"action"`
	Principal string          `json:"principal"`
	Project   string          `json:"project"`
	At        time.Time       `json:"at"`
	Payload   json.RawMessage `json:"payload,omitempty"`
	Digest    string          `json:"digest"`
}

func NewV2Event(action, principal, project string, at time.Time, payload any) (V2Event, error) {
	ev := V2Event{Version: V2Schema, ID: "", Action: action, Principal: principal, Project: project, At: at.UTC()}
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			return V2Event{}, err
		}
		ev.Payload = raw
	}
	return ev, nil
}

// WithEventID sets the caller-supplied stable event identity and its digest.
func (e *V2Event) WithEventID(id string) error {
	if !orderName.MatchString(id) {
		return errors.New("invalid V2 event id")
	}
	e.ID = id
	digest, err := v2EventDigest(*e)
	if err != nil {
		return err
	}
	e.Digest = digest
	return nil
}

func (e V2Event) Validate() error {
	if e.Version != V2Schema || !orderName.MatchString(e.Action) || !orderName.MatchString(e.ID) || strings.TrimSpace(e.Principal) == "" || len(e.Principal) > 200 || e.Project == "" || e.At.IsZero() {
		return errors.New("invalid V2 event")
	}
	if len(e.Payload) > v2RecordMax {
		return errors.New("oversized V2 event payload")
	}
	want, err := v2EventDigest(e)
	if err != nil || want != e.Digest {
		return errors.New("V2 event digest mismatch")
	}
	return nil
}

func v2EventDigest(e V2Event) (string, error) {
	// Digest excludes itself. Use a compact, deterministic shape so a
	// semantically identical retry produces the same value.
	body := struct {
		Version, ID, Action, Principal, Project string
		At                                      time.Time
		Payload                                 json.RawMessage
	}{e.Version, e.ID, e.Action, e.Principal, e.Project, e.At.UTC(), e.Payload}
	raw, err := json.Marshal(body)
	if err != nil {
		return "", err
	}
	return digestOfBytes(raw), nil
}

// V2Receipt is the durable outcome of one event. It lives inside the signed
// transition, so recovering a receipt never requires repeating the effect.
type V2Receipt struct {
	EventID     string    `json:"event_id"`
	EventDigest string    `json:"event_digest"`
	Action      string    `json:"action"`
	Outcome     string    `json:"outcome"`
	Stage       string    `json:"stage"`
	Sequence    uint64    `json:"sequence"`
	Revision    uint64    `json:"revision"`
	At          time.Time `json:"at"`
}

type V2Contribution struct {
	ID              string    `json:"id"`
	Parent          string    `json:"parent,omitempty"`
	Author          string    `json:"author"`
	Team            string    `json:"team,omitempty"`
	Role            string    `json:"role,omitempty"`
	Kind            string    `json:"kind,omitempty"`
	Text            string    `json:"text"`
	Digest          string    `json:"digest"`
	CandidateDigest string    `json:"candidate_digest,omitempty"`
	Generation      uint64    `json:"generation,omitempty"`
	Revision        uint64    `json:"revision"`
	At              time.Time `json:"at"`
}

type V2StageChange struct {
	From    string    `json:"from"`
	To      string    `json:"to"`
	Action  string    `json:"action"`
	EventID string    `json:"event_id"`
	Reason  string    `json:"reason,omitempty"`
	At      time.Time `json:"at"`
}

// V2Order is the compact signed head. Large unit state lives in Data under a
// bounded key, and immutable payloads live in content-addressed blobs.
type V2Order struct {
	Schema       string                     `json:"schema"`
	ID           string                     `json:"id"`
	Project      string                     `json:"project"`
	PolicyDigest string                     `json:"policy_digest,omitempty"`
	Stage        string                     `json:"stage"`
	Hold         string                     `json:"hold,omitempty"`
	Revision     uint64                     `json:"revision"`
	Generation   uint64                     `json:"generation"`
	Created      time.Time                  `json:"created"`
	Updated      time.Time                  `json:"updated"`
	Expires      time.Time                  `json:"expires,omitempty"`
	Inputs       map[string]V2Contribution  `json:"inputs"`
	Data         map[string]json.RawMessage `json:"data,omitempty"`
	Actions      map[string]V2Receipt       `json:"actions"`
	History      []V2StageChange            `json:"history,omitempty"`
}

func newV2Order(id, project string, ev V2Event) V2Order {
	o := V2Order{
		Schema: V2Schema, ID: id, Project: project, Stage: V2StageIntake,
		Revision: 0, Created: ev.At.UTC(), Updated: ev.At.UTC(),
		Inputs: map[string]V2Contribution{}, Actions: map[string]V2Receipt{},
	}
	if len(ev.Payload) > 0 {
		o.Data = map[string]json.RawMessage{"create": slices.Clone(ev.Payload)}
	}
	return o
}

func (o *V2Order) valid() error {
	if o == nil || o.Schema != V2Schema || !orderName.MatchString(o.ID) || !orderName.MatchString(o.Project) || !slices.Contains(v2Stages, o.Stage) {
		return errors.New("invalid V2 order record")
	}
	if o.Actions == nil || o.Inputs == nil {
		return errors.New("incomplete V2 order record")
	}
	return nil
}

// Unit stores unit-owned state under one bounded key. Keeping the state map
// generic lets disjoint components evolve without rewriting the journal type.
func (o *V2Order) Unit(key string, dst any) error {
	if !v2UnitKey.MatchString(key) || dst == nil {
		return errors.New("invalid V2 unit state key")
	}
	raw, ok := o.Data[key]
	if !ok {
		return os.ErrNotExist
	}
	return decodeOrder(raw, dst)
}

func (o *V2Order) PutUnit(key string, value any) error {
	if !v2UnitKey.MatchString(key) || value == nil {
		return errors.New("invalid V2 unit state key")
	}
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	if len(raw) > v2UnitStateMax {
		return errors.New("V2 unit state exceeds the journal limit")
	}
	if o.Data == nil {
		o.Data = map[string]json.RawMessage{}
	}
	o.Data[key] = raw
	return nil
}

func (o *V2Order) Contribution(id string) (V2Contribution, bool) {
	c, ok := o.Inputs[id]
	return c, ok
}

func (o *V2Order) AddContribution(c V2Contribution) error {
	if !orderName.MatchString(c.ID) || strings.TrimSpace(c.Author) == "" || strings.TrimSpace(c.Text) == "" || len(c.Text) > 1<<20 || c.At.IsZero() {
		return errors.New("invalid V2 contribution")
	}
	if _, exists := o.Inputs[c.ID]; exists {
		return errV2Conflict
	}
	if o.Inputs == nil {
		o.Inputs = map[string]V2Contribution{}
	}
	o.Inputs[c.ID] = c
	return nil
}

// Transition records a durable phase change. A transition to the current stage
// is not an error because some actions update state without changing phase.
func (o *V2Order) Transition(to, reason string, ev V2Event) error {
	if !slices.Contains(v2Stages, to) || ev.EventIDForHistory() == "" {
		return errors.New("invalid V2 transition")
	}
	if o.Stage == to {
		o.Stage = to
		return nil
	}
	o.History = append(o.History, V2StageChange{From: o.Stage, To: to, Action: ev.Action, EventID: ev.ID, Reason: reason, At: ev.At.UTC()})
	o.Stage = to
	return nil
}

func (e V2Event) EventIDForHistory() string { return e.ID }

// v2Journal mirrors the V1 append/read discipline with a distinct root,
// schema and signature domain. It reuses the same publish primitive because
// the durability argument (one complete file, hard-link commit) is unchanged.
type v2Journal struct {
	root, audit string
	key         ed25519.PrivateKey
	pub         ed25519.PublicKey
}

type v2Entry struct {
	Schema   string          `json:"schema"`
	Order    string          `json:"order"`
	Sequence uint64          `json:"sequence"`
	Previous string          `json:"previous"`
	Action   string          `json:"action"`
	Snapshot json.RawMessage `json:"snapshot"`
}

type v2Anchor struct {
	Digest    string `json:"digest"`
	Signature []byte `json:"signature"`
}

func (j v2Journal) lock(id string, write bool) (func(), error) {
	if !orderName.MatchString(id) || len(j.pub) != ed25519.PublicKeySize || j.root == j.audit {
		return nil, errors.New("invalid V2 order journal")
	}
	dir := filepath.Join(j.root, id)
	if write {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return nil, err
		}
	}
	f, err := os.Open(dir)
	if err != nil {
		return nil, err
	}
	op := syscall.LOCK_SH
	if write || len(j.key) > 0 {
		op = syscall.LOCK_EX
	}
	if err = syscall.Flock(int(f.Fd()), op); err != nil {
		f.Close()
		return nil, err
	}
	return func() { _ = f.Close() }, nil
}

func (j v2Journal) read(id string, seen map[string]bool) (v2Entry, string, error) {
	var current v2Entry
	if err := j.reconcile(id); err != nil {
		return current, "", err
	}
	var previous string
	var count int
	for _, base := range []string{j.root, j.audit} {
		entries, err := os.ReadDir(filepath.Join(base, id))
		if err != nil {
			return current, "", err
		}
		n := 0
		for _, e := range entries {
			if filepath.Ext(e.Name()) == ".json" {
				n++
			}
		}
		if base == j.root {
			count = n
		} else if n != count {
			return current, "", errors.New("V2 order requires checkpoint reconciliation")
		}
	}
	for i := 1; i <= count; i++ {
		name := orderFilename(uint64(i))
		raw, err := secretfile.Read(filepath.Join(j.root, id, name), v2RecordMax)
		if err != nil {
			return current, "", err
		}
		proof, err := secretfile.Read(filepath.Join(j.audit, id, name), 4096)
		if err != nil {
			return current, "", err
		}
		var a v2Anchor
		var e v2Entry
		digest := digestOfBytes(raw)
		if json.Unmarshal(proof, &a) != nil || a.Digest != digest || !ed25519.Verify(j.pub, []byte(v2JournalDomain+digest), a.Signature) ||
			json.Unmarshal(raw, &e) != nil || e.Schema != V2Schema || e.Previous != previous || e.Order != id || e.Sequence != uint64(i) || e.Action == "" || seen[e.Action] {
			return current, "", errors.New("unverified V2 order history")
		}
		seen[e.Action] = true
		current = e
		previous = digest
	}
	return current, previous, nil
}

func (j v2Journal) load(id string, dst any) (uint64, error) {
	if _, err := os.Stat(filepath.Join(j.root, id)); errors.Is(err, os.ErrNotExist) {
		return 0, os.ErrNotExist
	}
	unlock, err := j.lock(id, false)
	if err != nil {
		return 0, err
	}
	defer unlock()
	e, _, err := j.read(id, map[string]bool{})
	if err != nil {
		return 0, err
	}
	if e.Sequence == 0 {
		return 0, os.ErrNotExist
	}
	return e.Sequence, json.Unmarshal(e.Snapshot, dst)
}

func (j v2Journal) head(id string) (uint64, string, error) {
	if _, err := os.Stat(filepath.Join(j.root, id)); errors.Is(err, os.ErrNotExist) {
		return 0, "", os.ErrNotExist
	}
	unlock, err := j.lock(id, false)
	if err != nil {
		return 0, "", err
	}
	defer unlock()
	e, digest, err := j.read(id, map[string]bool{})
	if err != nil || e.Sequence == 0 {
		if err == nil {
			err = os.ErrNotExist
		}
		return 0, "", err
	}
	return e.Sequence, digest, nil
}

func (j v2Journal) append(id string, seq uint64, action string, state any) error {
	if len(j.key) != ed25519.PrivateKeySize || !j.key.Public().(ed25519.PublicKey).Equal(j.pub) || action == "" {
		return errors.New("missing V2 journal authority")
	}
	payload, err := json.Marshal(state)
	if err != nil {
		return err
	}
	unlock, err := j.lock(id, true)
	if err != nil {
		return err
	}
	defer unlock()
	audit := filepath.Join(j.audit, id)
	if seq == 0 {
		if err = os.MkdirAll(audit, 0700); err != nil {
			return err
		}
	}
	seen := map[string]bool{}
	prior, digest, err := j.read(id, seen)
	if err != nil {
		return err
	}
	if prior.Sequence == seq+1 && prior.Action == action && bytes.Equal(prior.Snapshot, payload) {
		return nil
	}
	if prior.Sequence != seq {
		return errV2Stale
	}
	if seen[action] {
		return errV2Conflict
	}
	entry := v2Entry{V2Schema, id, seq + 1, digest, action, payload}
	raw, err := json.Marshal(entry)
	if err != nil || len(raw) > v2RecordMax {
		return errors.New("invalid or oversized V2 order record")
	}
	h := digestOfBytes(raw)
	a := v2Anchor{Digest: h, Signature: ed25519.Sign(j.key, []byte(v2JournalDomain+h))}
	proof, err := json.Marshal(a)
	if err != nil {
		return err
	}
	if err = orderPublish(filepath.Join(j.root, id), ".transition", append(append(raw, '\n'), proof...)); err != nil {
		return err
	}
	return j.reconcile(id)
}

// A committed transition carries both bytes and signature before either volume
// changes. Recovery never invents a signature for an unanchored tail.
func (j v2Journal) reconcile(id string) error {
	dir := filepath.Join(j.root, id)
	file := filepath.Join(dir, ".transition")
	b, err := secretfile.Read(file, v2RecordMax+4097)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if len(j.key) == 0 {
		return errors.New("pending V2 transition needs coordinator recovery")
	}
	raw, proof, ok := bytes.Cut(b, []byte{'\n'})
	var entry v2Entry
	var a v2Anchor
	if !ok || len(raw) > v2RecordMax || len(proof) > 4096 || decodeOrder(raw, &entry) != nil || entry.Schema != V2Schema || entry.Sequence == 0 || entry.Order != id || decodeOrder(proof, &a) != nil || a.Digest != digestOfBytes(raw) || !ed25519.Verify(j.pub, []byte(v2JournalDomain+a.Digest), a.Signature) {
		return errors.New("invalid staged V2 order transition")
	}
	name := orderFilename(entry.Sequence)
	if err = orderPublish(dir, name, raw); err != nil {
		return err
	}
	if err = orderPublish(filepath.Join(j.audit, id), name, proof); err != nil {
		return err
	}
	if err = os.Remove(file); err != nil {
		return err
	}
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

// V2Summary is the private index row used by the console and health checks.
type V2Summary struct {
	ID         string    `json:"id"`
	Stage      string    `json:"stage"`
	Revision   uint64    `json:"revision"`
	Generation uint64    `json:"generation"`
	Updated    time.Time `json:"updated"`
}

type v2InventoryEntry struct {
	Sequence uint64    `json:"sequence"`
	Digest   string    `json:"digest"`
	Stage    string    `json:"stage"`
	Updated  time.Time `json:"updated"`
}

type v2InventoryFile struct {
	Schema  string                      `json:"schema"`
	Project string                      `json:"project"`
	Orders  map[string]v2InventoryEntry `json:"orders"`
	Updated time.Time                   `json:"updated"`
}

var errV2Reconcile = errors.New("V2 inventory and journal disagree; reconcile before dispatch")

// V2Desk owns the project's V2 journal, policy and inventory.
type V2Desk struct {
	journal v2Journal
	policy  OrderPolicy
	cfg     Config
	now     func() time.Time
	profile *OrderV2Profile
}

func OpenV2OrderDesk(cfg Config, writer bool) (*V2Desk, error) {
	o := cfg.Orders
	if err := validateV2OrdersFor(cfg, writer); err != nil {
		return nil, err
	}
	raw, err := secretfile.Read(o.PolicyFile, 2<<20)
	if err != nil {
		return nil, err
	}
	var policy OrderPolicy
	if err = decodeOrder(raw, &policy); err != nil {
		return nil, fmt.Errorf("order policy: %w", err)
	}
	if !orderName.MatchString(policy.Project) || len(policy.Teams) == 0 {
		return nil, errors.New("missing project or planning team registry")
	}
	if err = policy.ValidateDedicatedProofPolicy(); err != nil {
		return nil, fmt.Errorf("V2 order policy proof: %w", err)
	}
	keys, err := evidence.LoadPublicKeys(o.PublicKey)
	if err != nil || len(keys) != 1 {
		return nil, errors.New("need exactly one trusted order public key")
	}
	if err = validateV2OrderRoots(cfg); err != nil {
		return nil, err
	}
	j := v2Journal{
		root:  filepath.Join(o.Root, "v2", policy.Project, "journal"),
		audit: filepath.Join(o.AuditRoot, "v2", policy.Project),
		pub:   keys[0],
	}
	if writer {
		j.key, err = evidence.LoadSigningKey(o.KeyFile)
		if err != nil {
			return nil, err
		}
		for _, dir := range []string{j.root, j.audit, filepath.Join(o.Root, "v2", policy.Project, "blobs")} {
			if err = os.MkdirAll(dir, 0700); err != nil {
				return nil, err
			}
		}
	}
	desk := &V2Desk{journal: j, policy: policy, cfg: cfg, now: time.Now}
	if o.V2ProfileFile != "" {
		profile, loadErr := LoadOrderV2Profile(o.V2ProfileFile)
		if loadErr != nil {
			return nil, loadErr
		}
		if loadErr = profile.ValidateAgainstPolicy(policy, cfg); loadErr != nil {
			return nil, fmt.Errorf("V2 profile: %w", loadErr)
		}
		desk.profile = &profile
	}
	return desk, nil
}

func validateV2Orders(cfg Config) error {
	return validateV2OrdersFor(cfg, true)
}

// validateV2OrdersFor validates the activation row, enrollment, trust roots and
// queues. A protected writer still needs the journal signing key; a read-only
// worker desk (execution/verification) does not carry it.
func validateV2OrdersFor(cfg Config, requireKey bool) error {
	o := cfg.Orders
	switch o.V2Mode {
	case V2Shadow, V2Protected, V2Drain:
	case "", V2Disabled:
		return errors.New("V2 work orders disabled")
	default:
		return errors.New("invalid V2 orders mode")
	}
	if len(o.Repositories) == 0 || o.PolicyFile == "" || o.PublicKey == "" || !filepath.IsAbs(o.Root) || !filepath.IsAbs(o.AuditRoot) || o.Root == o.AuditRoot {
		return errors.New("invalid V2 orders enrollment, policy or trust roots")
	}
	// Validation and workers share V2Queues so an empty v2_queue derives
	// <orders.queue>-v2 exactly as the chart derives <taskQueue>-v2.
	if _, err := cfg.V2Queues(); err != nil {
		return err
	}
	if requireKey && o.V2Mode == V2Protected && o.KeyFile == "" {
		return errors.New("protected V2 orders need a signing key")
	}
	return nil
}

// validateV2OrderRoots requires existing canonical private storage directories.
func validateV2OrderRoots(cfg Config) error {
	for _, dir := range []string{cfg.Orders.Root, cfg.Orders.AuditRoot} {
		real, err := filepath.EvalSymlinks(dir)
		st, statErr := os.Stat(dir)
		if err != nil || real != dir || statErr != nil || !st.IsDir() || st.Mode().Perm()&0077 != 0 {
			return errors.New("V2 order storage requires private canonical directories")
		}
	}
	return nil
}

func (d *V2Desk) Project() string     { return d.policy.Project }
func (d *V2Desk) Policy() OrderPolicy { return d.policy }
func (d *V2Desk) Config() Config      { return d.cfg }
func (d *V2Desk) Now() time.Time      { return d.now().UTC() }
func (d *V2Desk) Protected() bool     { return d.cfg.Orders.V2Mode == V2Protected }

// V2OrderID derives a stable order identity from the creation event before any
// allocation, so a retried create can recover the same order.
func V2OrderID(project, eventID string) string {
	sum := sha256.Sum256([]byte(strings.Join([]string{"esf/order/v2", project, eventID}, "\x00")))
	return "v2-" + hex.EncodeToString(sum[:12])
}

func (d *V2Desk) OrderIDFor(ev V2Event) (string, error) {
	if err := ev.Validate(); err != nil || ev.Project != d.policy.Project || ev.Action != "create" {
		return "", errors.New("invalid V2 creation event")
	}
	return V2OrderID(ev.Project, ev.ID), nil
}

func (d *V2Desk) Create(ev V2Event) (V2Order, V2Receipt, error) {
	var empty V2Order
	var receipt V2Receipt
	id, err := d.OrderIDFor(ev)
	if err != nil {
		return empty, receipt, err
	}
	for range 8 {
		var order V2Order
		seq, err := d.journal.load(id, &order)
		if err == nil && seq > 0 {
			if err = order.valid(); err != nil || order.ID != id || order.Project != d.policy.Project {
				return empty, receipt, errors.New("invalid or mismatched V2 order")
			}
			got, ok := order.Actions[ev.ID]
			if !ok || got.EventDigest != ev.Digest {
				return empty, receipt, errV2Conflict
			}
			return order, got, nil
		}
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return empty, receipt, err
		}
		caps, capErr := d.ActivationCapabilities()
		if capErr != nil {
			return empty, receipt, capErr
		}
		if capErr = caps.Require(V2CapabilityNewOrder); capErr != nil {
			return empty, receipt, capErr
		}
		order = newV2Order(id, d.policy.Project, ev)
		receipt = V2Receipt{
			EventID: ev.ID, EventDigest: ev.Digest, Action: ev.Action,
			Outcome: "created", Stage: order.Stage, Sequence: 1, Revision: 0, At: ev.At.UTC(),
		}
		order.Actions[ev.ID] = receipt
		if err = d.journal.append(id, 0, v2Action(ev), order); err != nil {
			if errors.Is(err, errV2Stale) {
				continue
			}
			return empty, receipt, err
		}
		if err = d.syncInventory(); err != nil {
			return order, receipt, err
		}
		return order, receipt, nil
	}
	return empty, receipt, errV2Stale
}

func (d *V2Desk) Load(id string) (V2Order, uint64, error) {
	var order V2Order
	seq, err := d.journal.load(id, &order)
	if err != nil {
		return order, 0, err
	}
	if err = order.valid(); err != nil || order.ID != id || order.Project != d.policy.Project {
		return V2Order{}, 0, errors.New("invalid or mismatched V2 order")
	}
	return order, seq, nil
}

// Update applies a deterministic mutation to the current head. A repeated
// event returns its recorded receipt without rerunning the mutation. A
// mutation may be attempted more than once on CAS contention, so it must not
// perform external side effects.
func (d *V2Desk) Update(id string, ev V2Event, fn func(*V2Order) (string, error)) (V2Receipt, error) {
	var receipt V2Receipt
	if err := ev.Validate(); err != nil {
		return receipt, err
	}
	if ev.Project != d.policy.Project || ev.Action == "create" {
		return receipt, errors.New("invalid V2 update event")
	}
	if fn == nil {
		return receipt, errors.New("missing V2 transition")
	}
	for range 8 {
		var order V2Order
		seq, err := d.journal.load(id, &order)
		if err != nil {
			return receipt, err
		}
		if err = order.valid(); err != nil || order.ID != id || order.Project != d.policy.Project {
			return receipt, errors.New("invalid or mismatched V2 order")
		}
		if got, ok := order.Actions[ev.ID]; ok {
			if got.EventDigest != ev.Digest {
				return receipt, errV2Conflict
			}
			return got, nil
		}
		outcome, err := fn(&order)
		if err != nil {
			return receipt, err
		}
		order.Revision++
		order.Updated = ev.At.UTC()
		receipt = V2Receipt{
			EventID: ev.ID, EventDigest: ev.Digest, Action: ev.Action, Outcome: outcome,
			Stage: order.Stage, Sequence: seq + 1, Revision: order.Revision, At: ev.At.UTC(),
		}
		order.Actions[ev.ID] = receipt
		if err = d.journal.append(id, seq, v2Action(ev), order); err != nil {
			if errors.Is(err, errV2Stale) {
				continue
			}
			return receipt, err
		}
		if err = d.syncInventory(); err != nil {
			return receipt, err
		}
		return receipt, nil
	}
	return receipt, errV2Stale
}

func v2Action(ev V2Event) string {
	return "v2:" + ev.Action + ":" + ev.ID + ":" + strings.TrimPrefix(ev.Digest, "sha256:")[:16]
}

func (d *V2Desk) List(offset, limit int) ([]V2Summary, int, error) {
	entries, err := os.ReadDir(d.journal.root)
	if errors.Is(err, os.ErrNotExist) {
		return []V2Summary{}, 0, nil
	}
	if err != nil {
		return nil, 0, err
	}
	entries = slices.DeleteFunc(entries, func(e os.DirEntry) bool { return !e.IsDir() })
	slices.SortFunc(entries, func(a, b os.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
	total := len(entries)
	offset = min(max(offset, 0), total)
	count := min(max(limit, 0), total-offset)
	rows := make([]V2Summary, 0, count)
	for _, entry := range entries[offset : offset+count] {
		var order V2Order
		if _, err = d.journal.load(entry.Name(), &order); err != nil {
			return nil, 0, err
		}
		if order.Schema != V2Schema || order.ID != entry.Name() || order.Project != d.policy.Project {
			return nil, 0, errors.New("mismatched V2 order project")
		}
		rows = append(rows, V2Summary{ID: order.ID, Stage: order.Stage, Revision: order.Revision, Generation: order.Generation, Updated: order.Updated})
	}
	return rows, total, nil
}

func (d *V2Desk) inventoryPath() string {
	return filepath.Join(d.journal.audit, "inventory.json")
}

func (d *V2Desk) syncInventory() error {
	lock, err := d.inventoryLock()
	if err != nil {
		return err
	}
	defer lock()
	inv := v2InventoryFile{Schema: V2Inventory, Project: d.policy.Project, Orders: map[string]v2InventoryEntry{}}
	if raw, err := secretfile.Read(d.inventoryPath(), 8<<20); err == nil {
		if err = decodeOrder(raw, &inv); err != nil || inv.Schema != V2Inventory || inv.Project != d.policy.Project {
			return errors.New("invalid V2 inventory")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if inv.Orders == nil {
		inv.Orders = map[string]v2InventoryEntry{}
	}
	entries, err := os.ReadDir(d.journal.root)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		var order V2Order
		seq, err := d.journal.load(entry.Name(), &order)
		if err != nil {
			return err
		}
		_, digest, err := d.journal.head(entry.Name())
		if err != nil {
			return err
		}
		inv.Orders[entry.Name()] = v2InventoryEntry{Sequence: seq, Digest: digest, Stage: order.Stage, Updated: order.Updated}
	}
	inv.Updated = d.Now()
	raw, err := json.Marshal(inv)
	if err != nil {
		return err
	}
	return writeV2File(d.journal.audit, "inventory.json", raw)
}

func writeV2File(dir, name string, data []byte) error {
	f, err := os.CreateTemp(dir, ".pending-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if err = os.Rename(f.Name(), filepath.Join(dir, name)); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func (d *V2Desk) inventoryLock() (func(), error) {
	dir := d.journal.audit
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(dir, "inventory.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		f.Close()
		return nil, err
	}
	return func() { _ = f.Close() }, nil
}

// Locate verifies the inventory anchor against the signed journal. Dispatch
// and visibility use this instead of trusting the restored journal directory.
func (d *V2Desk) Locate(id string) (V2Summary, error) {
	var summary V2Summary
	raw, err := secretfile.Read(d.inventoryPath(), 8<<20)
	if err != nil {
		return summary, errV2Reconcile
	}
	var inv v2InventoryFile
	if err = decodeOrder(raw, &inv); err != nil || inv.Schema != V2Inventory || inv.Project != d.policy.Project {
		return summary, errV2Reconcile
	}
	entry, ok := inv.Orders[id]
	if !ok {
		return summary, errV2Reconcile
	}
	var order V2Order
	seq, err := d.journal.load(id, &order)
	if err != nil {
		return summary, errV2Reconcile
	}
	_, digest, err := d.journal.head(id)
	if err != nil || seq != entry.Sequence || digest != entry.Digest || order.Stage != entry.Stage {
		return summary, errV2Reconcile
	}
	return V2Summary{ID: order.ID, Stage: order.Stage, Revision: order.Revision, Generation: order.Generation, Updated: order.Updated}, nil
}

// Reconcile rebuilds the inventory from verified journals. It is an explicit
// recovery operation, never an automatic repair of a mismatched anchor.
func (d *V2Desk) Reconcile() error {
	if len(d.journal.key) == 0 {
		return errors.New("V2 reconciliation requires the coordinator key")
	}
	return d.syncInventory()
}

func (d *V2Desk) StoreBlob(data []byte) (string, error) {
	if len(data) == 0 || len(data) > v2BlobMax {
		return "", errors.New("invalid V2 blob size")
	}
	digest := digestOfBytes(data)
	dir := filepath.Join(d.cfg.Orders.Root, "v2", d.policy.Project, "blobs")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	if err := orderPublish(dir, strings.TrimPrefix(digest, "sha256:"), data); err != nil {
		return "", err
	}
	return digest, nil
}

func (d *V2Desk) Blob(digest string) ([]byte, error) {
	if !evidenceDigestShapePattern.MatchString(digest) {
		return nil, errors.New("invalid V2 blob digest")
	}
	dir := filepath.Join(d.cfg.Orders.Root, "v2", d.policy.Project, "blobs")
	data, err := secretfile.Read(filepath.Join(dir, strings.TrimPrefix(digest, "sha256:")), v2BlobMax)
	if err != nil {
		return nil, err
	}
	if digestOfBytes(data) != digest {
		return nil, errors.New("V2 blob digest mismatch")
	}
	return data, nil
}

// V2Export is a bounded private export of one order and its attachments.
type V2Export struct {
	Schema  string                     `json:"schema"`
	Order   V2Order                    `json:"order"`
	Bundles map[string]json.RawMessage `json:"bundles,omitempty"`
}

func (d *V2Desk) Export(id string) ([]byte, error) {
	order, _, err := d.Load(id)
	if err != nil {
		return nil, err
	}
	export := V2Export{Schema: "esf/order/export/v2", Order: order}
	raw, err := json.Marshal(export)
	if err != nil {
		return nil, err
	}
	if len(raw) > orderExportBytes {
		return nil, errors.New("V2 export exceeds the encoded limit")
	}
	return raw, nil
}

func (d *V2Desk) Import(raw []byte) (V2Order, error) {
	if len(raw) == 0 || len(raw) > orderExportBytes {
		return V2Order{}, errors.New("invalid V2 export size")
	}
	var export V2Export
	if err := decodeOrder(raw, &export); err != nil || export.Schema != "esf/order/export/v2" {
		return V2Order{}, errors.New("unknown V2 export version")
	}
	if err := export.Order.valid(); err != nil || export.Order.Project != d.policy.Project {
		return V2Order{}, errors.New("invalid V2 export")
	}
	return export.Order, nil
}
