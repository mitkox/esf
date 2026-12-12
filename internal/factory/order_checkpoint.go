package factory

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"syscall"

	"github.com/mitkox/esf/internal/secretfile"
)

var orderName = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9_-]{0,95}$")

// The audit root is an independently retained volume. Only the coordinator
// signs transitions. Other roles open the journal with just its public key.
type orderJournal struct {
	root, audit string
	key         ed25519.PrivateKey
	pub         ed25519.PublicKey
}
type orderEntry struct {
	Order    string
	Sequence uint64
	Previous string
	Action   string
	Snapshot json.RawMessage
}
type orderAnchor struct {
	Digest    string
	Signature []byte
}

func (j orderJournal) lock(id string, write bool) (func(), error) {
	if !orderName.MatchString(id) || len(j.pub) != ed25519.PublicKeySize || j.root == j.audit {
		return nil, errors.New("invalid order journal")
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
	if write {
		op = syscall.LOCK_EX
	}
	if err = syscall.Flock(int(f.Fd()), op); err != nil {
		f.Close()
		return nil, err
	}
	return func() { _ = f.Close() }, nil
}

// Link publishes one complete durable file and never replaces an existing
// decision. Retrying an interrupted commit is safe only for identical bytes.
func orderPublish(dir, name string, b []byte) error {
	f, err := os.CreateTemp(dir, ".pending-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(b); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	dst := filepath.Join(dir, name)
	if err = os.Link(f.Name(), dst); err != nil {
		if !errors.Is(err, os.ErrExist) {
			return err
		}
		existing, readErr := secretfile.Read(dst, int64(len(b))+1)
		if readErr != nil || !bytes.Equal(existing, b) {
			return errors.New("conflicting order record")
		}
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func orderFilename(seq uint64) string { return fmt.Sprintf("%020d.json", seq) }

func (j orderJournal) read(id string) (orderEntry, string, error) {
	var current orderEntry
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
			return current, "", errors.New("order requires checkpoint reconciliation")
		}
	}
	seen := map[string]bool{}
	for i := 1; i <= count; i++ {
		name := orderFilename(uint64(i))
		raw, err := secretfile.Read(filepath.Join(j.root, id, name), 32<<20)
		if err != nil {
			return current, "", err
		}
		proof, err := secretfile.Read(filepath.Join(j.audit, id, name), 4096)
		if err != nil {
			return current, "", err
		}
		var a orderAnchor
		var e orderEntry
		digest := digestOfBytes(raw)
		if json.Unmarshal(proof, &a) != nil || a.Digest != digest || !ed25519.Verify(j.pub, []byte("esf/order/journal/v1\x00"+digest), a.Signature) ||
			json.Unmarshal(raw, &e) != nil || e.Previous != previous || e.Order != id || e.Sequence != uint64(i) || e.Action == "" || seen[e.Action] {
			return current, "", errors.New("unverified order history")
		}
		seen[e.Action] = true
		current = e
		previous = digest
	}
	return current, previous, nil
}

func (j orderJournal) load(id string, dst any) (uint64, error) {
	unlock, err := j.lock(id, false)
	if err != nil {
		return 0, err
	}
	defer unlock()
	e, _, err := j.read(id)
	if err != nil {
		return 0, err
	}
	if e.Sequence == 0 {
		return 0, os.ErrNotExist
	}
	return e.Sequence, json.Unmarshal(e.Snapshot, dst)
}

func (j orderJournal) append(id string, seq uint64, action string, state any) error {
	if len(j.key) != ed25519.PrivateKeySize || !j.key.Public().(ed25519.PublicKey).Equal(j.pub) || action == "" {
		return errors.New("missing journal authority")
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
		if err = os.Mkdir(audit, 0700); err != nil && !errors.Is(err, os.ErrExist) {
			return err
		}
	}
	prior, digest, err := j.read(id)
	if err != nil {
		return err
	}
	if prior.Sequence == seq+1 && prior.Action == action && bytes.Equal(prior.Snapshot, payload) {
		return nil
	}
	if prior.Sequence != seq {
		return errors.New("stale order transition")
	}
	for i := uint64(1); i <= seq; i++ {
		old, err := secretfile.Read(filepath.Join(j.root, id, orderFilename(i)), 32<<20)
		if err != nil {
			return err
		}
		var header struct{ Action string }
		if json.Unmarshal(old, &header) != nil || action == header.Action {
			return errors.New("order action already consumed")
		}
	}
	entry := orderEntry{id, seq + 1, digest, action, payload}
	raw, err := json.Marshal(entry)
	if err != nil || len(raw) > 32<<20 {
		return errors.New("invalid or oversized order record")
	}
	h := digestOfBytes(raw)
	a := orderAnchor{h, ed25519.Sign(j.key, []byte("esf/order/journal/v1\x00"+h))}
	proof, err := json.Marshal(a)
	if err != nil {
		return err
	}
	name := orderFilename(seq + 1)
	if err = orderPublish(filepath.Join(j.root, id), name, raw); err != nil {
		return err
	}
	return orderPublish(audit, name, proof)
}
