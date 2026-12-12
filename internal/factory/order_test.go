package factory

import (
	"crypto/ed25519"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
)

func TestProtectedRepositories(t *testing.T) {
	dir := t.TempDir()
	cfg := Config{}
	cfg.Orders.Repositories = []string{"https://github.com/acme/engine.git", dir}
	for _, src := range []string{"git@github.com:ACME/engine.git", "https://GITHUB.COM:443/acme/engine", "https://github.com/acme/%65ngine", "https://github.com/acme/engine.git/", "local:" + dir, dir, "https://github.com/acme/%2fengine"} {
		if cfg.AllowLegacy(src, "") == nil {
			t.Errorf("admitted %s", src)
		}
	}
	if cfg.AllowLegacy("https://github.com/acme/engine-docs", "") != nil {
		t.Fatal("unrelated legacy source blocked")
	}
	if cfg.AllowLegacy("", dir) == nil {
		t.Fatal("local bypass")
	}
}
func TestOrderJournalRaceAndRestore(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(nil)
	j := orderJournal{root: t.TempDir(), audit: t.TempDir(), key: key, pub: pub}
	var wins atomic.Int32
	var wg sync.WaitGroup
	for _, action := range []string{"attest", "return"} {
		wg.Go(func() {
			if j.append("meter", 0, action, map[string]string{"decision": action}) == nil {
				wins.Add(1)
			}
		})
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("got %d committed actions", wins.Load())
	}
	var state map[string]string
	n, err := j.load("meter", &state)
	if err != nil || n != 1 {
		t.Fatalf("load %d %v", n, err)
	}
	if err = j.append("meter", 0, state["decision"], state); err != nil {
		t.Fatalf("retry: %v", err)
	}
	if err = j.append("meter", 0, state["decision"], map[string]string{"other": "changed"}); err == nil {
		t.Fatal("deduplication key accepted different content")
	}
	if err = j.append("meter", 1, "advance", state); err != nil {
		t.Fatal(err)
	}
	if err = os.Remove(filepath.Join(j.root, "meter", "00000000000000000002.json")); err != nil {
		t.Fatal(err)
	}
	if _, err = j.load("meter", &state); err == nil {
		t.Fatal("restored journal lost later decision")
	}
}
