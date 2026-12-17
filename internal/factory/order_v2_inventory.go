package factory

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/mitkox/esf/internal/sandbox"
	"github.com/mitkox/esf/internal/sandbox/cube"
)

// KTD8/KTD9 operator guest inventory and cleanup. Provider inventory List is
// the authenticated source: it is read through the coordinator's Cube
// credentials and every cleanup decision is bound to the durable order/effect
// claim record. The exported JSON keeps the health/restore --guests shape
// (a bounded list of {id, metadata} records) and contains no prompts, people,
// accounts or evidence.
const (
	v2GuestInventoryMax      = 10_000
	v2GuestInventoryBytesMax = 8 << 20
	v2GuestIdentityMax       = 256
	v2GuestMetadataMax       = 32
	v2GuestMetadataKeyMax    = 64
	v2GuestMetadataValueMax  = 1024
)

// V2GuestRecord is one owned provider guest as exported for health/restore.
type V2GuestRecord struct {
	ID       string            `json:"id"`
	Metadata map[string]string `json:"metadata"`
}

// V2CleanupReport counts owned-guest cleanup without exposing guest IDs.
type V2CleanupReport struct {
	Order     string `json:"order,omitempty"`
	Scanned   int    `json:"scanned"`
	Owned     int    `json:"owned"`
	Removed   int    `json:"removed"`
	Retained  int    `json:"retained"`
	Uncertain int    `json:"uncertain"`
}

func normalizeV2GuestRecords(records []V2GuestRecord) ([]V2GuestRecord, error) {
	if len(records) > v2GuestInventoryMax {
		return nil, errors.New("oversized V2 guest inventory")
	}
	seen := make(map[string]bool, len(records))
	out := make([]V2GuestRecord, 0, len(records))
	for _, record := range records {
		id := record.ID
		if id == "" || strings.TrimSpace(id) != id || len(id) > v2GuestIdentityMax {
			return nil, errors.New("invalid V2 guest inventory record")
		}
		if seen[id] {
			return nil, errors.New("duplicate V2 guest inventory record")
		}
		seen[id] = true
		if len(record.Metadata) > v2GuestMetadataMax {
			return nil, errors.New("V2 guest inventory metadata exceeds its bound")
		}
		metadata := make(map[string]string, len(record.Metadata))
		for key, value := range record.Metadata {
			if key == "" || len(key) > v2GuestMetadataKeyMax || strings.TrimSpace(key) != key ||
				strings.ContainsAny(key, "\x00\r\n") || len(value) > v2GuestMetadataValueMax ||
				strings.ContainsAny(value, "\x00") {
				return nil, errors.New("invalid V2 guest inventory metadata")
			}
			metadata[key] = value
		}
		out = append(out, V2GuestRecord{ID: id, Metadata: metadata})
	}
	slices.SortFunc(out, func(a, b V2GuestRecord) int { return strings.Compare(a.ID, b.ID) })
	return out, nil
}

// EncodeV2GuestInventory validates and serializes one bounded inventory. The
// result is compatible with the health/restore --guests file format.
func EncodeV2GuestInventory(records []V2GuestRecord) ([]byte, error) {
	normalized, err := normalizeV2GuestRecords(records)
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(normalized)
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 || len(raw) > v2GuestInventoryBytesMax {
		return nil, errors.New("V2 guest inventory exceeds its bound")
	}
	return raw, nil
}

// DecodeV2GuestInventory strictly decodes one bounded operator inventory.
func DecodeV2GuestInventory(raw []byte) ([]V2GuestRecord, error) {
	if len(raw) == 0 || len(raw) > v2GuestInventoryBytesMax {
		return nil, errors.New("invalid V2 guest inventory size")
	}
	var records []V2GuestRecord
	if err := decodeOrder(raw, &records); err != nil {
		return nil, errors.New("invalid V2 guest inventory")
	}
	return normalizeV2GuestRecords(records)
}

// ValidateV2GuestInventoryPath refuses a target that is not in an existing
// canonical owner-only directory or that is not a regular owner-only file.
func ValidateV2GuestInventoryPath(path string) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return errors.New("V2 guest inventory path must be absolute and canonical")
	}
	dir := filepath.Dir(path)
	real, err := filepath.EvalSymlinks(dir)
	if err != nil || real != dir {
		return errors.New("V2 guest inventory needs a canonical directory")
	}
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return errors.New("V2 guest inventory needs a private directory")
	}
	if target, err := os.Lstat(path); err == nil {
		if !target.Mode().IsRegular() || target.Mode().Perm()&0077 != 0 {
			return errors.New("V2 guest inventory target must be an owner-only regular file")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return errors.New("V2 guest inventory target is unavailable")
	}
	return nil
}

// WriteV2GuestInventory writes one bounded inventory as an owner-only regular
// file. The temporary file is created 0600 in the same private directory and
// renamed over the target, so a pre-existing symlink is replaced, never
// followed.
func WriteV2GuestInventory(path string, records []V2GuestRecord) error {
	raw, err := EncodeV2GuestInventory(records)
	if err != nil {
		return err
	}
	if err = ValidateV2GuestInventoryPath(path); err != nil {
		return err
	}
	dir := filepath.Dir(path)
	file, err := os.CreateTemp(dir, ".v2-guests-")
	if err != nil {
		return err
	}
	tmp := file.Name()
	defer os.Remove(tmp)
	if err = file.Chmod(0600); err != nil {
		_ = file.Close()
		return err
	}
	if _, err = file.Write(raw); err != nil {
		_ = file.Close()
		return err
	}
	if err = file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	if err = file.Close(); err != nil {
		return err
	}
	if err = os.Rename(tmp, path); err != nil {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return errors.New("V2 guest inventory target is not private")
	}
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// NewV2InventoryProvider opens the coordinator's Cube provider for inventory,
// reconciliation and cleanup. Its create guard refuses every Create, so an
// operator or recovery path can never create new work through it.
func NewV2InventoryProvider(cfg Config) (*cube.Provider, error) {
	return cube.New(cfg.Cube, cube.WithCreateGuard(func(context.Context, sandbox.Spec) error {
		return errors.New("V2 inventory access cannot create guests")
	}))
}

// V2ProviderInventory reads the authenticated provider inventory and returns
// it as bounded, sorted records compatible with health/restore --guests.
func V2ProviderInventory(ctx context.Context, cfg Config) ([]V2GuestRecord, error) {
	provider, err := NewV2InventoryProvider(cfg)
	if err != nil {
		return nil, errors.New("V2 Cube provider is unavailable for inventory")
	}
	defer provider.Close()
	infos, err := provider.List(ctx)
	if err != nil {
		return nil, errors.New("V2 provider guest inventory is unavailable")
	}
	if len(infos) > v2GuestInventoryMax {
		return nil, errors.New("oversized V2 guest inventory")
	}
	records := make([]V2GuestRecord, 0, len(infos))
	for _, info := range infos {
		metadata := make(map[string]string, len(info.Metadata))
		for key, value := range info.Metadata {
			metadata[key] = value
		}
		records = append(records, V2GuestRecord{ID: info.ID, Metadata: metadata})
	}
	return normalizeV2GuestRecords(records)
}

// v2InventoryGuestPurposeAllowed limits cleanup to the owned attempt,
// qualification and trial guest classes. Planning and unrelated guests are
// never removed by operator cleanup.
func v2InventoryGuestPurposeAllowed(purpose string) bool {
	if purpose == "attempt" || purpose == V2PhaseTrial {
		return true
	}
	if !strings.HasPrefix(purpose, "qualification-") {
		return false
	}
	phase := strings.TrimPrefix(purpose, "qualification-")
	if phase == "" || len(phase) > 64 {
		return false
	}
	for _, r := range phase {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			return false
		}
	}
	return true
}

// ownedV2Guest reports whether one provider guest is bound to a durable
// order/effect reservation or creation claim. Unknown attribution is never
// owned.
func (d *V2Desk) ownedV2Guest(info sandbox.Info, orderID, effectID string) (bool, error) {
	if info.ID == "" || strings.TrimSpace(info.ID) != info.ID || len(info.ID) > v2GuestIdentityMax || info.Metadata == nil {
		return false, nil
	}
	if info.Metadata[v2MetadataOrigin] != v2OriginV2 {
		return false, nil
	}
	order := info.Metadata[v2MetadataOrder]
	effect := info.Metadata[v2MetadataEffect]
	if !orderName.MatchString(order) || !v2EffectIDShape.MatchString(effect) ||
		!v2InventoryGuestPurposeAllowed(info.Metadata[v2MetadataPurpose]) {
		return false, nil
	}
	if orderID != "" && order != orderID {
		return false, nil
	}
	if effectID != "" && effect != effectID {
		return false, nil
	}
	loaded, _, err := d.Load(order)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, errors.New("V2 order journal is unavailable for guest ownership")
	}
	budget, err := v2OrderBudget(&loaded)
	if err != nil {
		return false, errors.New("V2 order budget is unavailable for guest ownership")
	}
	reservation, ok := budget.Reservations[effect]
	if !ok {
		return false, nil
	}
	purpose := info.Metadata[v2MetadataPurpose]
	switch reservation.Phase {
	case V2PhaseAttempt, V2PhaseRepair:
		if purpose != "attempt" {
			return false, nil
		}
	case V2PhaseVerification:
		if !strings.HasPrefix(purpose, "qualification-") {
			return false, nil
		}
	case V2PhaseTrial:
		if purpose != V2PhaseTrial {
			return false, nil
		}
	default:
		return false, nil
	}
	if reservation.CubeID != "" && reservation.CubeID != info.ID {
		return false, nil
	}
	if claim, ok := budget.Claims[V2ClaimCreation+"/"+effect]; ok && claim.GuestID != "" && claim.GuestID != info.ID {
		return false, nil
	}
	return true, nil
}

// CleanupOwnedGuests destroys only provider guests whose ownership marker and
// durable claim binding prove them owned. It never creates work, never destroys
// an unattributed guest and reports removal only after a fresh inventory List
// confirms absence. An unconfirmed removal keeps the caller's cleanup unproven.
func (d *V2Desk) CleanupOwnedGuests(ctx context.Context, provider sandbox.Provider, orderID string) (V2CleanupReport, error) {
	report := V2CleanupReport{Order: orderID}
	if d == nil || ctx == nil || provider == nil {
		return report, errors.New("V2 owned-guest cleanup requires a desk, context and provider")
	}
	if orderID != "" && !orderName.MatchString(orderID) {
		return report, errors.New("invalid V2 order identity for cleanup")
	}
	caps, err := d.ActivationCapabilities()
	if err != nil {
		return report, err
	}
	if err = caps.Require(V2CapabilityCleanup); err != nil {
		return report, err
	}
	live, err := provider.List(ctx)
	if err != nil {
		return report, errors.New("V2 provider guest inventory is unavailable")
	}
	if len(live) > v2GuestInventoryMax {
		return report, errors.New("oversized V2 guest inventory")
	}
	report.Scanned = len(live)
	owned := make([]sandbox.Info, 0, len(live))
	for _, info := range live {
		isOwned, ownErr := d.ownedV2Guest(info, orderID, "")
		if ownErr != nil {
			return report, ownErr
		}
		if !isOwned {
			report.Retained++
			continue
		}
		owned = append(owned, info)
	}
	report.Owned = len(owned)
	for _, info := range owned {
		if err = provider.Destroy(ctx, info.ID); err != nil {
			report.Uncertain++
		}
	}
	after, err := provider.List(ctx)
	if err != nil {
		report.Uncertain += len(owned)
		if report.Uncertain > report.Owned {
			report.Uncertain = report.Owned
		}
		return report, errors.New("V2 owned-guest cleanup could not be confirmed")
	}
	remaining := make(map[string]bool, len(after))
	for _, info := range after {
		remaining[info.ID] = true
	}
	removed := 0
	for _, info := range owned {
		if remaining[info.ID] {
			continue
		}
		removed++
	}
	report.Removed = removed
	report.Uncertain = report.Owned - removed
	if report.Uncertain > 0 {
		return report, errors.New("V2 owned-guest cleanup is unconfirmed")
	}
	return report, nil
}

// CleanupV2OwnedGuests is the production operator caller: it opens a read-only
// desk and the guarded provider, then removes only proven-owned attempt,
// qualification and trial guests.
func CleanupV2OwnedGuests(ctx context.Context, cfg Config, orderID string) (V2CleanupReport, error) {
	var report V2CleanupReport
	desk, err := OpenV2OrderDesk(cfg, false)
	if err != nil {
		return report, err
	}
	provider, err := NewV2InventoryProvider(cfg)
	if err != nil {
		return report, errors.New("V2 Cube provider is unavailable for cleanup")
	}
	defer provider.Close()
	return desk.CleanupOwnedGuests(ctx, provider, orderID)
}

// ReconcileCreationWithProvider resolves a lost creation reply from the
// authenticated provider inventory. It never invents a no-start: a claimed or
// in-flight right with no signed evidence stays held.
func (d *V2Desk) ReconcileCreationWithProvider(ctx context.Context, provider sandbox.Provider, orderID, effectID string, evidence *V2AdmissionEvidence) (V2FirstUseClaim, error) {
	var claim V2FirstUseClaim
	if d == nil || ctx == nil || provider == nil || !orderName.MatchString(orderID) || !v2EffectIDShape.MatchString(effectID) {
		return claim, errors.New("invalid V2 creation reconciliation")
	}
	caps, err := d.ActivationCapabilities()
	if err != nil {
		return claim, err
	}
	if err = caps.Require(V2CapabilityReconciliation); err != nil {
		return claim, err
	}
	infos, err := provider.List(ctx)
	if err != nil {
		return claim, errors.New("V2 provider guest inventory is unavailable")
	}
	if len(infos) > v2GuestInventoryMax {
		return claim, errors.New("oversized V2 guest inventory")
	}
	return d.ReconcileCreation(orderID, effectID, infos, evidence)
}

// ReconcileV2Creation is the production operator caller for creation
// reconciliation. It opens the writer desk and guarded provider.
func ReconcileV2Creation(ctx context.Context, cfg Config, orderID, effectID string, evidence *V2AdmissionEvidence) (V2FirstUseClaim, error) {
	var claim V2FirstUseClaim
	if !orderName.MatchString(orderID) || !v2EffectIDShape.MatchString(effectID) {
		return claim, errors.New("invalid V2 creation reconciliation request")
	}
	desk, err := OpenV2OrderDesk(cfg, true)
	if err != nil {
		return claim, err
	}
	provider, err := NewV2InventoryProvider(cfg)
	if err != nil {
		return claim, errors.New("V2 Cube provider is unavailable for reconciliation")
	}
	defer provider.Close()
	return desk.ReconcileCreationWithProvider(ctx, provider, orderID, effectID, evidence)
}

// ReconcileV2Trial is the production operator caller for trial reconciliation.
// It uses the authenticated provider inventory and never records a trial
// receipt or creates a guest.
func ReconcileV2Trial(ctx context.Context, cfg Config, orderID, eventID string) (V2TrialReconcileResult, error) {
	var result V2TrialReconcileResult
	if !orderName.MatchString(orderID) || !orderName.MatchString(eventID) {
		return result, errors.New("invalid V2 trial reconciliation request")
	}
	desk, err := OpenV2OrderDesk(cfg, true)
	if err != nil {
		return result, err
	}
	provider, err := NewV2InventoryProvider(cfg)
	if err != nil {
		return result, errors.New("V2 Cube provider is unavailable for trial reconciliation")
	}
	defer provider.Close()
	caps, err := desk.ActivationCapabilities()
	if err != nil {
		return result, err
	}
	if err = caps.Require(V2CapabilityReconciliation); err != nil {
		return result, err
	}
	return desk.ReconcileOrderV2Trial(ctx, provider, orderID, eventID, "coordinator")
}

// v2LazyInventorySource defers opening the read-only Cube provider until the
// recovery probe needs it, so a shadow or drain worker without protected
// execution still gets authenticated inventory when its configuration allows.
func v2LazyInventorySource(cfg Config) func(context.Context) ([]sandbox.Info, error) {
	var once sync.Once
	var provider *cube.Provider
	var initErr error
	return func(ctx context.Context) ([]sandbox.Info, error) {
		once.Do(func() {
			provider, initErr = NewV2InventoryProvider(cfg)
		})
		if initErr != nil {
			return nil, fmt.Errorf("V2 Cube provider is unavailable for inventory: %w", initErr)
		}
		return provider.List(ctx)
	}
}
