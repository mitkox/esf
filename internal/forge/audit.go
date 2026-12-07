package forge

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Audit outcomes.
const (
	OutcomeSuccess = "SUCCESS"
	OutcomeFailed  = "FAILED"
)

// Audit actions recorded by the intake surface.
const (
	ActionWebhook  = "forge-webhook"
	ActionSubmit   = "forge-submit"
	ActionSchedule = "forge-schedule"
	ActionSweep    = "forge-sweep"
)

// Entry is one intake audit record.
//
// Every accepted, refused or duplicated delivery leaves one. Rejected webhook
// requests have no change yet, so ingress entries live in a forge-scoped trail
// rather than on a change; a successful submission is additionally recorded on
// the change's own audit trail by the lifecycle intake entry. Values are never
// token or secret material.
type Entry struct {
	At          time.Time `json:"at"`
	Action      string    `json:"action"`
	Source      string    `json:"source,omitempty"`
	Channel     string    `json:"channel,omitempty"`
	DeliveryID  string    `json:"delivery_id,omitempty"`
	WorkItemID  string    `json:"work_item_id,omitempty"`
	Revision    string    `json:"work_item_revision,omitempty"`
	ChangeID    string    `json:"change_id,omitempty"`
	ActorID     string    `json:"actor_id,omitempty"`
	ActorSource string    `json:"actor_source,omitempty"`
	Verified    bool      `json:"verified,omitempty"`
	Outcome     string    `json:"outcome"`
	Detail      string    `json:"detail,omitempty"`
	Error       string    `json:"error,omitempty"`
}

// Auditor records intake audit entries. A nil auditor discards entries.
type Auditor interface {
	Record(Entry) error
}

// NopAuditor discards every entry.
type NopAuditor struct{}

func (NopAuditor) Record(Entry) error { return nil }

// FileAuditor appends the forge-scoped audit trail at
// <artifact-root>/forge/audit.jsonl.
type FileAuditor struct {
	path string
}

// NewFileAuditor returns a file-backed intake auditor.
func NewFileAuditor(artifactRoot string) (*FileAuditor, error) {
	if strings.TrimSpace(artifactRoot) == "" {
		return nil, errors.New("forge audit: artifact root is required")
	}
	dir := filepath.Join(artifactRoot, ForgeDirName)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("forge audit: create %s: %w", dir, err)
	}
	return &FileAuditor{path: filepath.Join(dir, "audit.jsonl")}, nil
}

// Record appends one entry. The file is opened with O_APPEND so concurrent
// writers cannot truncate each other, and is created owner-only.
func (a *FileAuditor) Record(entry Entry) error {
	if a == nil {
		return errors.New("forge audit: auditor is nil")
	}
	if entry.At.IsZero() {
		entry.At = time.Now().UTC()
	}
	if entry.Outcome == "" {
		entry.Outcome = OutcomeSuccess
	}
	data, err := json.Marshal(entry)
	if err != nil {
		return fmt.Errorf("forge audit: encode entry: %w", err)
	}
	file, err := os.OpenFile(a.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("forge audit: open %s: %w", a.path, err)
	}
	defer file.Close()
	if _, err := file.Write(append(data, '\n')); err != nil {
		return fmt.Errorf("forge audit: append: %w", err)
	}
	return file.Sync()
}

// ReadAudit returns the forge-scoped audit trail, oldest first. A missing trail
// is not an error.
func ReadAudit(artifactRoot string) ([]Entry, error) {
	if strings.TrimSpace(artifactRoot) == "" {
		return nil, errors.New("forge audit: artifact root is required")
	}
	path := filepath.Join(artifactRoot, ForgeDirName, "audit.jsonl")
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("forge audit: read: %w", err)
	}
	var entries []Entry
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var entry Entry
		if err := json.Unmarshal(line, &entry); err != nil {
			// A corrupt line must not hide the rest of the trail.
			entries = append(entries, Entry{Action: "unreadable", Outcome: OutcomeFailed, Error: err.Error()})
			continue
		}
		entries = append(entries, entry)
	}
	if err := scanner.Err(); err != nil {
		return entries, fmt.Errorf("forge audit: scan: %w", err)
	}
	return entries, nil
}

// audit records one entry and reports the write error. Callers decide whether a
// failed audit write blocks the response; an accepted intake never depends on
// the ingress trail.
func audit(a Auditor, entry Entry) error {
	if a == nil {
		return nil
	}
	return a.Record(entry)
}
