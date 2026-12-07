package forge

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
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
		Provider: "github-actions", RunID: "run-1001", Commit: testHeadA, CheckContext: "ci/build-and-test",
	})
	if err != nil {
		t.Fatalf("Lookup: %v", err)
	}
	if stored.ResultDigest != record.ResultDigest {
		t.Fatalf("stored digest = %q, want %q", stored.ResultDigest, record.ResultDigest)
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
		Provider: "github-actions", RunID: "run-1001", Commit: testHeadB, CheckContext: "ci/build-and-test",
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
		Provider: "github-actions", RunID: "run-1001", Commit: testHeadA, CheckContext: "ci/build-and-test",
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
