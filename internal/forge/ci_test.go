package forge

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const testCIKey = "kkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkk"

var testCINow = time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)

func testCIResult(head string) CIResult {
	return CIResult{
		Provider:     "github-actions",
		Repository:   "acme/app",
		RunID:        "run-1001",
		Commit:       head,
		CheckContext: "ci/build-and-test",
		Conclusion:   CIConclusionSuccess,
		Actor:        "github-actions[bot]",
		ActorKind:    "Bot",
		ObservedAt:   testCINow.Add(-time.Minute),
	}
}

func newTestCIIngester(t *testing.T) (*CIIngester, string) {
	t.Helper()
	dir := t.TempDir()
	keyPath := writeSecretFile(t, dir, "ci.key", testCIKey)
	cfg := DefaultCIConfig()
	cfg.Provider = "github-actions"
	cfg.ArtifactRoot = filepath.Join(dir, "artifacts")
	cfg.SigningKeyFile = keyPath
	ingester, err := NewCIIngester(cfg)
	if err != nil {
		t.Fatalf("NewCIIngester: %v", err)
	}
	ingester.Now = func() time.Time { return testCINow }
	return ingester, dir
}

func signedTestCIResult(t *testing.T, result CIResult) SignedCIResult {
	t.Helper()
	signed, err := SignCIResult([]byte(testCIKey), result)
	if err != nil {
		t.Fatalf("SignCIResult: %v", err)
	}
	return signed
}

func TestCIConfigValidation(t *testing.T) {
	dir := t.TempDir()
	keyPath := writeSecretFile(t, dir, "ci.key", testCIKey)
	cases := []struct {
		name    string
		mutate  func(*CIConfig)
		wantErr bool
	}{
		{name: "valid", mutate: func(c *CIConfig) {
			c.Provider = "github-actions"
			c.ArtifactRoot = filepath.Join(dir, "artifacts")
			c.SigningKeyFile = keyPath
		}},
		{name: "missing provider", mutate: func(c *CIConfig) {
			c.ArtifactRoot = filepath.Join(dir, "artifacts")
			c.SigningKeyFile = keyPath
		}, wantErr: true},
		{name: "relative artifact root", mutate: func(c *CIConfig) {
			c.Provider = "github-actions"
			c.ArtifactRoot = "artifacts"
			c.SigningKeyFile = keyPath
		}, wantErr: true},
		{name: "relative key path", mutate: func(c *CIConfig) {
			c.Provider = "github-actions"
			c.ArtifactRoot = filepath.Join(dir, "artifacts")
			c.SigningKeyFile = "ci.key"
		}, wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := DefaultCIConfig()
			tc.mutate(&cfg)
			err := cfg.Validate()
			if tc.wantErr && err == nil {
				t.Fatalf("Validate() = nil, want error")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("Validate() = %v, want nil", err)
			}
		})
	}
}

func TestCIIngestAcceptsCurrentRevision(t *testing.T) {
	ingester, _ := newTestCIIngester(t)
	if got := ingester.Capabilities(); !got.IngestResults {
		t.Fatalf("Capabilities() = %+v, want CI result ingestion", got)
	}
	if ingester.Name() != "github-actions" {
		t.Fatalf("Name() = %q, want the configured provider", ingester.Name())
	}
	result := testCIResult(testHeadA)
	signed := signedTestCIResult(t, result)
	if len(signed.Signature) != 64 {
		t.Fatalf("signature length = %d, want 64 hex characters", len(signed.Signature))
	}

	record, err := ingester.Ingest(context.Background(), CIExpectation{
		Repository: "acme/app", Commit: testHeadA, CheckContext: "ci/build-and-test",
	}, signed)
	if err != nil {
		t.Fatalf("Ingest: %v", err)
	}
	if record.Duplicate {
		t.Fatalf("record.Duplicate = true on first ingestion")
	}
	if record.Result.Commit != testHeadA || record.Result.CheckContext != "ci/build-and-test" {
		t.Fatalf("record = %+v, want the signed result facts", record)
	}
	if !strings.HasPrefix(record.ResultDigest, "sha256:") {
		t.Fatalf("record.ResultDigest = %q, want a sha256 digest", record.ResultDigest)
	}
	if !record.IngestedAt.Equal(testCINow) {
		t.Fatalf("record.IngestedAt = %v, want %v", record.IngestedAt, testCINow)
	}

	stored, err := ingester.Lookup(CIResultKey{
		Provider: "github-actions", Repository: "acme/app", RunID: "run-1001", Commit: testHeadA, CheckContext: "ci/build-and-test",
	})
	if err != nil {
		t.Fatalf("Lookup: %v", err)
	}
	if stored.ResultDigest != record.ResultDigest {
		t.Fatalf("stored digest = %q, want %q", stored.ResultDigest, record.ResultDigest)
	}
}

func TestCIIngestScopesRunToRepository(t *testing.T) {
	ingester, _ := newTestCIIngester(t)
	for _, repo := range []string{"acme/app", "acme/fork"} {
		result := testCIResult(testHeadA)
		result.Repository = repo
		expected := CIExpectation{Repository: repo, Commit: result.Commit, CheckContext: result.CheckContext}
		record, err := ingester.Ingest(context.Background(), expected, signedTestCIResult(t, result))
		if err != nil || record.Duplicate {
			t.Fatalf("first delivery to %s: duplicate=%t err=%v", repo, record.Duplicate, err)
		}
		stored, err := ingester.Lookup(CIResultKey{
			Provider: result.Provider, Repository: repo, RunID: result.RunID, Commit: result.Commit, CheckContext: result.CheckContext,
		})
		if err != nil || stored.Result.Repository != repo {
			t.Fatalf("lookup for %s: %+v, error %v", repo, stored, err)
		}
	}
	records, err := ingester.ListRecords()
	if err != nil || len(records) != 2 {
		t.Fatalf("records = %+v, error %v", records, err)
	}
}

func TestCIRepositoryScopedLookupPreservesLegacyDelivery(t *testing.T) {
	ingester, _ := newTestCIIngester(t)
	result := testCIResult(testHeadA)
	expected := CIExpectation{Repository: result.Repository, Commit: result.Commit, CheckContext: result.CheckContext}
	signed := signedTestCIResult(t, result)
	record, err := ingester.Ingest(context.Background(), expected, signed)
	if err != nil {
		t.Fatal(err)
	}
	// Simulate the original on-disk filename, which omitted the repository.
	sum := sha256.Sum256([]byte("esf-forge-ci-result\x00github-actions\x00run-1001\x00" + testHeadA + "\x00ci/build-and-test"))
	key := result.key()
	if err := os.Rename(filepath.Join(ingester.dir, key.recordName()), filepath.Join(ingester.dir, hex.EncodeToString(sum[:])+".json")); err != nil {
		t.Fatal(err)
	}
	if stored, err := ingester.Lookup(key); err != nil || stored.ResultDigest != record.ResultDigest {
		t.Fatalf("legacy lookup: %+v, error %v", stored, err)
	}
	if replay, err := ingester.Ingest(context.Background(), expected, signed); err != nil || !replay.Duplicate {
		t.Fatalf("legacy replay: %+v, error %v", replay, err)
	}
	result.Conclusion = CIConclusionFailure
	if _, err := ingester.Ingest(context.Background(), expected, signedTestCIResult(t, result)); !errors.Is(err, ErrCIConflict) {
		t.Fatalf("legacy conflict: %v", err)
	}
	key.Repository = "acme/fork"
	if _, err := ingester.Lookup(key); !errors.Is(err, ErrCIResultNotFound) {
		t.Fatalf("legacy success attributed to fork: %v", err)
	}
	result.Repository, expected.Repository = key.Repository, key.Repository
	if _, err := ingester.Ingest(context.Background(), expected, signedTestCIResult(t, result)); err != nil {
		t.Fatalf("legacy delivery blocked another repository: %v", err)
	}
}

func TestCIIngestStaleRevisionRefused(t *testing.T) {
	ingester, _ := newTestCIIngester(t)
	result := testCIResult(testHeadB)

	_, err := ingester.Ingest(context.Background(), CIExpectation{
		Repository: "acme/app", Commit: testHeadA, CheckContext: "ci/build-and-test",
	}, signedTestCIResult(t, result))
	if !errors.Is(err, ErrCIStale) {
		t.Fatalf("Ingest error = %v, want ErrCIStale", err)
	}
	if _, err := ingester.Lookup(CIResultKey{
		Provider: "github-actions", Repository: "acme/app", RunID: "run-1001", Commit: testHeadB, CheckContext: "ci/build-and-test",
	}); !errors.Is(err, ErrCIResultNotFound) {
		t.Fatalf("stale result was stored: %v", err)
	}
}

func TestCIIngestRefusesUnsignedUnattributableAndFutureResults(t *testing.T) {
	ingester, _ := newTestCIIngester(t)
	expected := CIExpectation{Repository: "acme/app", Commit: testHeadA, CheckContext: "ci/build-and-test"}

	cases := []struct {
		name  string
		build func() SignedCIResult
		want  error
	}{
		{
			name:  "unsigned",
			build: func() SignedCIResult { return SignedCIResult{Result: testCIResult(testHeadA)} },
			want:  ErrCIUnsigned,
		},
		{
			name: "bad signature",
			build: func() SignedCIResult {
				signed := signedTestCIResult(t, testCIResult(testHeadA))
				signed.Signature = strings.Repeat("0", 64)
				return signed
			},
			want: ErrCIInvalidSignature,
		},
		{
			name: "bad signature over tampered revision",
			build: func() SignedCIResult {
				signed := signedTestCIResult(t, testCIResult(testHeadA))
				signed.Result.Commit = testHeadB
				return signed
			},
			want: ErrCIInvalidSignature,
		},
		{
			name: "missing run attribution",
			build: func() SignedCIResult {
				result := testCIResult(testHeadA)
				result.RunID = ""
				return signCIResult([]byte(testCIKey), result)
			},
			want: ErrCIUnattributable,
		},
		{
			name: "missing actor attribution",
			build: func() SignedCIResult {
				result := testCIResult(testHeadA)
				result.Actor = ""
				return signCIResult([]byte(testCIKey), result)
			},
			want: ErrCIUnattributable,
		},
		{
			name: "missing check context",
			build: func() SignedCIResult {
				result := testCIResult(testHeadA)
				result.CheckContext = ""
				return signCIResult([]byte(testCIKey), result)
			},
			want: ErrCIUnattributable,
		},
		{
			name: "future dated",
			build: func() SignedCIResult {
				result := testCIResult(testHeadA)
				result.ObservedAt = testCINow.Add(time.Hour)
				return signedTestCIResult(t, result)
			},
			want: ErrCIFutureDated,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ingester.Ingest(context.Background(), expected, tc.build())
			if !errors.Is(err, tc.want) {
				t.Fatalf("Ingest error = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestCIIngestRefusesWrongProviderAndRepository(t *testing.T) {
	ingester, _ := newTestCIIngester(t)

	wrongProvider := testCIResult(testHeadA)
	wrongProvider.Provider = "other-ci"
	_, err := ingester.Ingest(context.Background(), CIExpectation{Repository: "acme/app", Commit: testHeadA},
		signedTestCIResult(t, wrongProvider))
	if !errors.Is(err, ErrCIWrongProvider) {
		t.Fatalf("Ingest error = %v, want ErrCIWrongProvider", err)
	}

	_, err = ingester.Ingest(context.Background(), CIExpectation{Repository: "acme/other", Commit: testHeadA},
		signedTestCIResult(t, testCIResult(testHeadA)))
	if !errors.Is(err, ErrCIWrongRepository) {
		t.Fatalf("Ingest error = %v, want ErrCIWrongRepository", err)
	}

	_, err = ingester.Ingest(context.Background(), CIExpectation{Repository: "acme/app"},
		signedTestCIResult(t, testCIResult(testHeadA)))
	if err == nil {
		t.Fatal("Ingest without an expected revision succeeded, want a fail-closed error")
	}
}

func TestCIIngestDuplicateConvergesAndConflictRefuses(t *testing.T) {
	ingester, _ := newTestCIIngester(t)
	result := testCIResult(testHeadA)
	expected := CIExpectation{Repository: "acme/app", Commit: testHeadA, CheckContext: "ci/build-and-test"}

	first, err := ingester.Ingest(context.Background(), expected, signedTestCIResult(t, result))
	if err != nil {
		t.Fatalf("first Ingest: %v", err)
	}
	second, err := ingester.Ingest(context.Background(), expected, signedTestCIResult(t, result))
	if err != nil {
		t.Fatalf("duplicate Ingest: %v", err)
	}
	if !second.Duplicate {
		t.Fatalf("second record.Duplicate = false, want true")
	}
	if second.ResultDigest != first.ResultDigest {
		t.Fatalf("duplicate digest = %q, want %q", second.ResultDigest, first.ResultDigest)
	}

	failing := result
	failing.Conclusion = CIConclusionFailure
	if _, err := ingester.Ingest(context.Background(), expected, signedTestCIResult(t, failing)); !errors.Is(err, ErrCIConflict) {
		t.Fatalf("conflicting Ingest error = %v, want ErrCIConflict", err)
	}
	stored, err := ingester.Lookup(CIResultKey{
		Provider: "github-actions", Repository: "acme/app", RunID: "run-1001", Commit: testHeadA, CheckContext: "ci/build-and-test",
	})
	if err != nil {
		t.Fatalf("Lookup: %v", err)
	}
	if stored.Result.Conclusion != CIConclusionSuccess {
		t.Fatalf("stored conclusion = %q, want the original success", stored.Result.Conclusion)
	}
}

func TestCIIngestStoresOwnerOnlyEvidence(t *testing.T) {
	ingester, dir := newTestCIIngester(t)
	if _, err := ingester.Ingest(context.Background(), CIExpectation{
		Repository: "acme/app", Commit: testHeadA, CheckContext: "ci/build-and-test",
	}, signedTestCIResult(t, testCIResult(testHeadA))); err != nil {
		t.Fatalf("Ingest: %v", err)
	}
	recordDir := filepath.Join(dir, "artifacts", ForgeDirName, "ci")
	info, err := os.Stat(recordDir)
	if err != nil {
		t.Fatalf("stat record dir: %v", err)
	}
	if info.Mode().Perm() != 0o700 {
		t.Fatalf("record dir mode = %04o, want 0700", info.Mode().Perm())
	}
	entries, err := os.ReadDir(recordDir)
	if err != nil {
		t.Fatalf("read record dir: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("record files = %d, want 1", len(entries))
	}
	fileInfo, err := os.Stat(filepath.Join(recordDir, entries[0].Name()))
	if err != nil {
		t.Fatalf("stat record: %v", err)
	}
	if fileInfo.Mode().Perm() != 0o600 {
		t.Fatalf("record mode = %04o, want 0600", fileInfo.Mode().Perm())
	}
	body, err := os.ReadFile(filepath.Join(recordDir, entries[0].Name()))
	if err != nil {
		t.Fatalf("read record: %v", err)
	}
	if !strings.Contains(string(body), testHeadA) || !strings.Contains(string(body), "run-1001") {
		t.Fatalf("record does not carry the provider binding: %s", body)
	}
}

// M3: concurrent conflicting deliveries for one key cannot both pass a
// read-then-write check. Exactly one claims the record; every other conflicting
// delivery is refused instead of overwriting it.
func TestCIConcurrentConflictingDeliveriesAreAtomic(t *testing.T) {
	ingester, _ := newTestCIIngester(t)
	expected := CIExpectation{Repository: "acme/app", Commit: testHeadA, CheckContext: "ci/build-and-test"}
	success := signedTestCIResult(t, testCIResult(testHeadA))
	failing := testCIResult(testHeadA)
	failing.Conclusion = CIConclusionFailure
	failure := signedTestCIResult(t, failing)

	const workers = 16
	start := make(chan struct{})
	results := make([]error, workers)
	duplicates := make([]bool, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			<-start
			signed := success
			if index%2 == 1 {
				signed = failure
			}
			record, err := ingester.Ingest(context.Background(), expected, signed)
			results[index] = err
			duplicates[index] = record.Duplicate
		}(i)
	}
	close(start)
	wg.Wait()

	created, converged, conflicts := 0, 0, 0
	for index, err := range results {
		switch {
		case err == nil:
			if duplicates[index] {
				converged++
			} else {
				created++
			}
		case errors.Is(err, ErrCIConflict):
			conflicts++
		default:
			t.Fatalf("worker %d error = %v, want nil or ErrCIConflict", index, err)
		}
	}
	if created != 1 {
		t.Fatalf("created records = %d, want exactly 1 (atomic claim)", created)
	}
	if converged+conflicts != workers-1 {
		t.Fatalf("converged=%d conflicts=%d, want %d non-creating outcomes", converged, conflicts, workers-1)
	}

	stored, err := ingester.Lookup(CIResultKey{
		Provider: "github-actions", Repository: "acme/app", RunID: "run-1001", Commit: testHeadA, CheckContext: "ci/build-and-test",
	})
	if err != nil {
		t.Fatalf("Lookup after concurrent deliveries: %v", err)
	}
	if stored.Result.Conclusion != CIConclusionSuccess && stored.Result.Conclusion != CIConclusionFailure {
		t.Fatalf("stored conclusion = %q, want one of the delivered facts", stored.Result.Conclusion)
	}
	records, err := ingester.ListRecords()
	if err != nil {
		t.Fatalf("ListRecords: %v", err)
	}
	if len(records) != 1 {
		t.Fatalf("stored records = %d, want 1", len(records))
	}
}

// L5: one artifact root may host several CI ingesters; ListRecords returns only
// the configured provider's records.
func TestCIListRecordsFiltersByProvider(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "artifacts")
	keyPath := writeSecretFile(t, dir, "ci.key", testCIKey)
	newIngester := func(provider string) *CIIngester {
		cfg := DefaultCIConfig()
		cfg.Provider = provider
		cfg.ArtifactRoot = root
		cfg.SigningKeyFile = keyPath
		ingester, err := NewCIIngester(cfg)
		if err != nil {
			t.Fatalf("NewCIIngester(%s): %v", provider, err)
		}
		ingester.Now = func() time.Time { return testCINow }
		return ingester
	}
	githubActions := newIngester("github-actions")
	otherCI := newIngester("other-ci")
	expected := CIExpectation{Repository: "acme/app", Commit: testHeadA, CheckContext: "ci/build-and-test"}
	if _, err := githubActions.Ingest(context.Background(), expected, signedTestCIResult(t, testCIResult(testHeadA))); err != nil {
		t.Fatalf("github-actions Ingest: %v", err)
	}
	otherResult := testCIResult(testHeadA)
	otherResult.Provider = "other-ci"
	otherResult.RunID = "run-2002"
	if _, err := otherCI.Ingest(context.Background(), expected, signedTestCIResult(t, otherResult)); err != nil {
		t.Fatalf("other-ci Ingest: %v", err)
	}

	githubRecords, err := githubActions.ListRecords()
	if err != nil {
		t.Fatalf("github-actions ListRecords: %v", err)
	}
	if len(githubRecords) != 1 || githubRecords[0].Result.Provider != "github-actions" {
		t.Fatalf("github-actions records = %+v, want only its own provider", githubRecords)
	}
	otherRecords, err := otherCI.ListRecords()
	if err != nil {
		t.Fatalf("other-ci ListRecords: %v", err)
	}
	if len(otherRecords) != 1 || otherRecords[0].Result.Provider != "other-ci" {
		t.Fatalf("other-ci records = %+v, want only its own provider", otherRecords)
	}
}
