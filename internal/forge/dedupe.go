package forge

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// ForgeDirName is the directory under the artifact root that holds intake
// deduplication records, the reconciliation cursor and the ingress audit trail.
// It sits beside the change store so backup and restore move them together.
const ForgeDirName = "forge"

// ErrDeliveryReplay reports a provider delivery that was already accepted. It
// is different from a converging duplicate of the same work-item revision: a
// replayed delivery is refused, while a second distinct delivery converges.
var ErrDeliveryReplay = errors.New("forge: delivery id was already accepted")

// DedupeStore is the durable intake deduplication index.
//
// Two facts are recorded separately:
//
//   - a work-item revision index, so two deliveries of the same revision
//     converge on one change even when they carry different delivery ids;
//   - a delivery index, so a provider (or an attacker holding a valid body and
//     signature) cannot replay one delivery into a second change.
//
// Files are written atomically and owner-only. Every key is hashed into its
// file name, so a provider-controlled identifier can never escape the store.
type DedupeStore struct {
	root string
}

// NewDedupeStore returns a store rooted at an artifact root.
func NewDedupeStore(artifactRoot string) (*DedupeStore, error) {
	if strings.TrimSpace(artifactRoot) == "" {
		return nil, errors.New("forge dedupe: artifact root is required")
	}
	abs, err := filepath.Abs(artifactRoot)
	if err != nil {
		return nil, fmt.Errorf("forge dedupe: resolve root %q: %w", artifactRoot, err)
	}
	root := filepath.Join(abs, ForgeDirName)
	for _, sub := range []string{"intakes", "deliveries", "sweep"} {
		if err := os.MkdirAll(filepath.Join(root, sub), 0o700); err != nil {
			return nil, fmt.Errorf("forge dedupe: create %s: %w", filepath.Join(root, sub), err)
		}
	}
	return &DedupeStore{root: root}, nil
}

// Root returns the forge state directory.
func (s *DedupeStore) Root() string { return s.root }

// LookupIntake returns the accepted change for a work-item revision, if any.
func (s *DedupeStore) LookupIntake(source, workItemID, workItemRevision string) (IntakeRecord, bool, error) {
	var record IntakeRecord
	path := filepath.Join(s.root, "intakes", keyHash("intake", source, workItemID, workItemRevision)+".json")
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return IntakeRecord{}, false, nil
		}
		return IntakeRecord{}, false, fmt.Errorf("forge dedupe: read intake record: %w", err)
	}
	if err := json.Unmarshal(data, &record); err != nil {
		return IntakeRecord{}, false, fmt.Errorf("forge dedupe: decode intake record: %w", err)
	}
	return record, true, nil
}

// RecordIntake durably maps a work-item revision to its change. An already
// recorded revision is left untouched: the first accepted delivery owns it.
func (s *DedupeStore) RecordIntake(record IntakeRecord) error {
	if record.Source == "" || record.WorkItemID == "" || record.WorkItemRevision == "" || record.ChangeID == "" {
		return errors.New("forge dedupe: intake record is incomplete")
	}
	if record.At.IsZero() {
		record.At = time.Now().UTC()
	}
	data, err := json.Marshal(record)
	if err != nil {
		return fmt.Errorf("forge dedupe: encode intake record: %w", err)
	}
	path := filepath.Join(s.root, "intakes", keyHash("intake", record.Source, record.WorkItemID, record.WorkItemRevision)+".json")
	if _, err := writeExclusive(path, data); err != nil {
		if errors.Is(err, os.ErrExist) {
			return nil
		}
		return fmt.Errorf("forge dedupe: record intake: %w", err)
	}
	return nil
}

// DeliverySeen reports whether this provider delivery was already accepted.
func (s *DedupeStore) DeliverySeen(source, deliveryID string) (bool, error) {
	path := filepath.Join(s.root, "deliveries", keyHash("delivery", source, deliveryID)+".json")
	_, err := os.Stat(path)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return false, fmt.Errorf("forge dedupe: stat delivery: %w", err)
}

// RecordDelivery claims a provider delivery. ErrDeliveryReplay is returned when
// the delivery was already recorded.
func (s *DedupeStore) RecordDelivery(delivery Delivery) error {
	if delivery.Source == "" || delivery.DeliveryID == "" || delivery.ChangeID == "" {
		return errors.New("forge dedupe: delivery record is incomplete")
	}
	if delivery.At.IsZero() {
		delivery.At = time.Now().UTC()
	}
	data, err := json.Marshal(delivery)
	if err != nil {
		return fmt.Errorf("forge dedupe: encode delivery: %w", err)
	}
	path := filepath.Join(s.root, "deliveries", keyHash("delivery", delivery.Source, delivery.DeliveryID)+".json")
	if _, err := writeExclusive(path, data); err != nil {
		if errors.Is(err, os.ErrExist) {
			return ErrDeliveryReplay
		}
		return fmt.Errorf("forge dedupe: record delivery: %w", err)
	}
	return nil
}

// ForgetDelivery removes a claimed delivery that produced no durable change, so
// a provider retry is not refused as a replay. It is used only after a
// submission failed before any change was recorded.
func (s *DedupeStore) ForgetDelivery(source, deliveryID string) error {
	path := filepath.Join(s.root, "deliveries", keyHash("delivery", source, deliveryID)+".json")
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("forge dedupe: forget delivery: %w", err)
	}
	return nil
}

// SweepCursor returns the last successful sweep time for a source.
func (s *DedupeStore) SweepCursor(source string) (time.Time, bool, error) {
	path := filepath.Join(s.root, "sweep", keyHash("sweep", source)+".json")
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return time.Time{}, false, nil
		}
		return time.Time{}, false, fmt.Errorf("forge dedupe: read sweep cursor: %w", err)
	}
	var cursor struct {
		Source      string    `json:"source"`
		LastSweptAt time.Time `json:"last_swept_at"`
	}
	if err := json.Unmarshal(data, &cursor); err != nil {
		return time.Time{}, false, fmt.Errorf("forge dedupe: decode sweep cursor: %w", err)
	}
	if cursor.LastSweptAt.IsZero() {
		return time.Time{}, false, nil
	}
	return cursor.LastSweptAt, true, nil
}

// SetSweepCursor records a successful sweep time atomically.
func (s *DedupeStore) SetSweepCursor(source string, at time.Time) error {
	if strings.TrimSpace(source) == "" {
		return errors.New("forge dedupe: sweep source is required")
	}
	data, err := json.Marshal(struct {
		Source      string    `json:"source"`
		LastSweptAt time.Time `json:"last_swept_at"`
	}{Source: source, LastSweptAt: at.UTC()})
	if err != nil {
		return fmt.Errorf("forge dedupe: encode sweep cursor: %w", err)
	}
	path := filepath.Join(s.root, "sweep", keyHash("sweep", source)+".json")
	if err := writeAtomic(path, data); err != nil {
		return fmt.Errorf("forge dedupe: write sweep cursor: %w", err)
	}
	return nil
}

// keyHash hashes a dedupe key into a path-safe file name.
func keyHash(parts ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(sum[:])
}

// writeExclusive creates path with O_EXCL. A concurrent claim is reported as
// os.ErrExist so the caller can treat it as a duplicate.
func writeExclusive(path string, data []byte) (bool, error) {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return false, err
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return false, err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return false, err
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(path)
		return false, err
	}
	return true, nil
}

// writeAtomic writes data to path through a synced temporary file and rename.
func writeAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".forge-*")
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
	return os.Rename(tmpName, path)
}
