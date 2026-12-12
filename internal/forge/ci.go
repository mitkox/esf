package forge

// The provider-agnostic CI result ingester.
//
// Results are authenticated by an HMAC over the canonical result and attributed
// to the reporting actor. A result is keyed by provider, repository, run, commit and check
// context: a replay of the same key converges, a different result for the same
// key is refused rather than overwriting evidence, and a result for any revision
// other than the expected pull-request head is stale. The record path is claimed
// with an atomic exclusive create, so concurrent conflicting deliveries cannot
// both pass a read-then-write check and overwrite each other.

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/mitkox/esf/internal/tomlx"
)

// CIConclusion is one provider check conclusion.
type CIConclusion string

const (
	CIConclusionSuccess        CIConclusion = "success"
	CIConclusionFailure        CIConclusion = "failure"
	CIConclusionCancelled      CIConclusion = "cancelled"
	CIConclusionTimedOut       CIConclusion = "timed_out"
	CIConclusionSkipped        CIConclusion = "skipped"
	CIConclusionNeutral        CIConclusion = "neutral"
	CIConclusionActionRequired CIConclusion = "action_required"
)

// Valid reports whether the conclusion is one this binary understands.
func (c CIConclusion) Valid() bool {
	switch c {
	case CIConclusionSuccess, CIConclusionFailure, CIConclusionCancelled,
		CIConclusionTimedOut, CIConclusionSkipped, CIConclusionNeutral,
		CIConclusionActionRequired:
		return true
	default:
		return false
	}
}

// CIResult is one authenticated CI check result.
type CIResult struct {
	Provider     string       `json:"provider"`
	Repository   string       `json:"repository"`
	RunID        string       `json:"run_id"`
	Commit       string       `json:"commit"`
	CheckContext string       `json:"check_context"`
	Conclusion   CIConclusion `json:"conclusion"`
	// Actor is the provider-attributed reporting identity. Without it the
	// result is unattributable and refused.
	Actor     string `json:"actor"`
	ActorKind string `json:"actor_kind,omitempty"`
	// ObservedAt is the check completion time reported by the provider.
	ObservedAt time.Time `json:"observed_at"`
}

// Validate rejects a result that cannot be attributed to one check on one
// revision. Signature verification is separate and always runs before a result
// is stored.
func (r CIResult) Validate() error {
	var problems []string
	if _, err := ValidateSelectorValue("provider", r.Provider); err != nil {
		problems = append(problems, err.Error())
	}
	if _, err := validateRepository(r.Repository); err != nil {
		problems = append(problems, err.Error())
	}
	if _, err := ValidateSelectorValue("run id", r.RunID); err != nil {
		problems = append(problems, err.Error())
	}
	if _, err := validateCommitSHA("commit", r.Commit); err != nil {
		problems = append(problems, err.Error())
	}
	if _, err := ValidateSelectorValue("check context", r.CheckContext); err != nil {
		problems = append(problems, err.Error())
	}
	if _, err := ValidateSelectorValue("actor", r.Actor); err != nil {
		problems = append(problems, err.Error())
	}
	if r.Conclusion != "" && !r.Conclusion.Valid() {
		return fmt.Errorf("%w: unknown conclusion %q", ErrCIInvalidResult, r.Conclusion)
	}
	if r.Conclusion == "" {
		problems = append(problems, "conclusion is required")
	}
	if r.ObservedAt.IsZero() {
		problems = append(problems, "observed_at is required")
	}
	if len(problems) > 0 {
		return fmt.Errorf("%w: %s", ErrCIUnattributable, strings.Join(problems, "; "))
	}
	return nil
}

// SignedCIResult is one CI result and its HMAC signature. The signature covers
// every field of Result, so a rewritten revision or conclusion fails
// verification.
type SignedCIResult struct {
	Result    CIResult `json:"result"`
	Signature string   `json:"signature"`
}

// CIExpectation is the lifecycle's expected review target for one ingestion. The
// expected commit is required: without it a stale result could be accepted.
type CIExpectation struct {
	Repository string `json:"repository"`
	Commit     string `json:"commit"`
	// CheckContext, when set, must match the result's check context.
	CheckContext string `json:"check_context,omitempty"`
}

// CIResultKey identifies one check within a provider repository. Run IDs and
// commits can coincide across repositories, including forks.
type CIResultKey struct {
	Provider     string `json:"provider"`
	Repository   string `json:"repository"`
	RunID        string `json:"run_id"`
	Commit       string `json:"commit"`
	CheckContext string `json:"check_context"`
}

func (r CIResult) key() CIResultKey {
	return CIResultKey{
		Provider: r.Provider, Repository: r.Repository, RunID: r.RunID,
		Commit: r.Commit, CheckContext: r.CheckContext,
	}
}

// Validate rejects a key that cannot address one stored result.
func (k CIResultKey) Validate() error {
	var problems []string
	if _, err := ValidateSelectorValue("provider", k.Provider); err != nil {
		problems = append(problems, err.Error())
	}
	if _, err := validateRepository(k.Repository); err != nil {
		problems = append(problems, err.Error())
	}
	if _, err := ValidateSelectorValue("run id", k.RunID); err != nil {
		problems = append(problems, err.Error())
	}
	if _, err := validateCommitSHA("commit", k.Commit); err != nil {
		problems = append(problems, err.Error())
	}
	if _, err := ValidateSelectorValue("check context", k.CheckContext); err != nil {
		problems = append(problems, err.Error())
	}
	if len(problems) > 0 {
		return errors.New("forge: ci result key: " + strings.Join(problems, "; "))
	}
	return nil
}

// recordName is the deterministic owner-only file name for one key.
func (k CIResultKey) recordName() string {
	sum := sha256.Sum256([]byte("esf-forge-ci-result\x00" + k.Provider + "\x00" + k.Repository + "\x00" + k.RunID + "\x00" + k.Commit + "\x00" + k.CheckContext))
	return hex.EncodeToString(sum[:]) + ".json"
}

// CIResultRecord is one stored, verified CI result.
type CIResultRecord struct {
	Result       CIResult  `json:"result"`
	IngestedAt   time.Time `json:"ingested_at"`
	ResultDigest string    `json:"result_digest"`
	// Duplicate reports that this ingestion converged on an already stored
	// identical result. It is not stored on disk.
	Duplicate bool `json:"-"`
}

// CIConfig is the CI ingester configuration.
type CIConfig struct {
	// Provider is the CI provider key this ingester accepts (for example
	// "github-actions"). No result from another provider is accepted.
	Provider string `toml:"provider"`
	// ArtifactRoot is the factory artifact root. Verified results are stored
	// under <root>/forge/ci.
	ArtifactRoot string `toml:"-"`
	// SigningKeyFile is the absolute owner-only HMAC key shared with the CI
	// publisher. It is never printed or stored.
	SigningKeyFile string `toml:"signing_key_file"`
	// MaxClockSkew bounds how far in the future a signed observation may be.
	// Empty/zero defaults to five minutes.
	MaxClockSkew tomlx.Duration `toml:"max_clock_skew"`
}

// DefaultCIConfig returns the CI ingester defaults.
func DefaultCIConfig() CIConfig {
	return CIConfig{MaxClockSkew: tomlx.FromStd(defaultCIMaxClockSkew)}
}

const defaultCIMaxClockSkew = 5 * time.Minute

// Validate checks the CI ingester configuration and reads the signing key
// through the shared private-file reader.
func (c CIConfig) Validate() error {
	var problems []string
	if _, err := ValidateSelectorValue("provider", c.Provider); err != nil {
		problems = append(problems, err.Error())
	}
	if !filepath.IsAbs(strings.TrimSpace(c.ArtifactRoot)) {
		problems = append(problems, "artifact_root must be an absolute path")
	}
	if _, err := readCISigningKey(c.SigningKeyFile); err != nil {
		problems = append(problems, "signing_key_file: "+err.Error())
	}
	if c.MaxClockSkew < 0 {
		problems = append(problems, "max_clock_skew must not be negative")
	}
	if len(problems) > 0 {
		return errors.New("forge: ci: " + strings.Join(problems, "; "))
	}
	return nil
}

// readCISigningKey loads the shared CI HMAC key through the bounded,
// owner-only private-file reader.
func readCISigningKey(path string) ([]byte, error) {
	body, err := readForgeSecret(path, "ci signing key")
	if err != nil {
		return nil, err
	}
	key := []byte(strings.TrimSpace(string(body)))
	if len(key) < mergeSigningKeyMinBytes {
		return nil, fmt.Errorf("ci signing key must be at least %d bytes", mergeSigningKeyMinBytes)
	}
	if strings.ContainsAny(string(key), " \t\r\n") {
		return nil, errors.New("ci signing key must not contain whitespace")
	}
	return key, nil
}

// CIIngester is the durable CI result ingester.
type CIIngester struct {
	provider string
	key      []byte
	dir      string
	maxSkew  time.Duration
	// Now is the clock. Tests inject it; production leaves it nil.
	Now func() time.Time
}

// NewCIIngester validates the configuration, reads the signing key and returns
// the durable ingester.
func NewCIIngester(cfg CIConfig) (*CIIngester, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	key, err := readCISigningKey(cfg.SigningKeyFile)
	if err != nil {
		return nil, fmt.Errorf("forge: ci: %w", err)
	}
	dir := filepath.Join(strings.TrimSpace(cfg.ArtifactRoot), ForgeDirName, "ci")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("forge: ci: create %s: %w", dir, err)
	}
	maxSkew := cfg.MaxClockSkew.Std()
	if maxSkew == 0 {
		maxSkew = defaultCIMaxClockSkew
	}
	return &CIIngester{
		provider: strings.TrimSpace(cfg.Provider),
		key:      key,
		dir:      dir,
		maxSkew:  maxSkew,
	}, nil
}

// Name returns the configured provider key.
func (c *CIIngester) Name() string {
	if c == nil {
		return ""
	}
	return c.provider
}

// Capabilities reports what the ingester supports.
func (c *CIIngester) Capabilities() CICapabilities {
	if c == nil || c.key == nil {
		return CICapabilities{}
	}
	return CICapabilities{IngestResults: true}
}

// String redacts the ingester's signing key in %v output.
func (c CIIngester) String() string {
	return fmt.Sprintf("forge.CIIngester{provider:%q, configured:%t}", c.provider, c.key != nil)
}

// GoString redacts the ingester's signing key in %#v output.
func (c CIIngester) GoString() string { return c.String() }

func (c *CIIngester) now() time.Time {
	if c != nil && c.Now != nil {
		return c.Now().UTC()
	}
	return time.Now().UTC()
}

// SignCIResult signs one structurally valid result with the shared CI key.
func SignCIResult(key []byte, result CIResult) (SignedCIResult, error) {
	if len(key) < mergeSigningKeyMinBytes {
		return SignedCIResult{}, fmt.Errorf("forge: ci signing key must be at least %d bytes", mergeSigningKeyMinBytes)
	}
	if err := result.Validate(); err != nil {
		return SignedCIResult{}, err
	}
	return signCIResult(key, result), nil
}

// signCIResult signs a result without validating it. It exists so the ingester
// tests can prove that an invalid or unattributable payload is refused even
// when its signature is well formed.
func signCIResult(key []byte, result CIResult) SignedCIResult {
	canonical, err := json.Marshal(result)
	if err != nil {
		return SignedCIResult{}
	}
	mac := hmac.New(sha256.New, key)
	mac.Write(canonical)
	return SignedCIResult{Result: result, Signature: hex.EncodeToString(mac.Sum(nil))}
}

// verifyCIResultSignature checks the HMAC over the canonical result.
func verifyCIResultSignature(key []byte, signed SignedCIResult) error {
	provided := strings.TrimSpace(signed.Signature)
	if provided == "" {
		return ErrCIUnsigned
	}
	if len(key) < mergeSigningKeyMinBytes {
		return ErrCIInvalidSignature
	}
	canonical, err := json.Marshal(signed.Result)
	if err != nil {
		return ErrCIInvalidSignature
	}
	mac := hmac.New(sha256.New, key)
	mac.Write(canonical)
	expected := hex.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(expected), []byte(strings.ToLower(provided))) {
		return ErrCIInvalidSignature
	}
	return nil
}

// resultDigest returns the canonical content digest of one result.
func ciResultDigest(result CIResult) (string, error) {
	canonical, err := json.Marshal(result)
	if err != nil {
		return "", fmt.Errorf("forge: ci: encode result: %w", err)
	}
	sum := sha256.Sum256(canonical)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// Ingest authenticates one provider result, checks it against the expected
// review target, and stores it durably. A replay of the same key converges on
// the stored record; a different result for the same key is a conflict.
func (c *CIIngester) Ingest(ctx context.Context, expected CIExpectation, signed SignedCIResult) (CIResultRecord, error) {
	if c == nil || c.key == nil {
		return CIResultRecord{}, fmt.Errorf("%w: ci ingester is not configured", ErrCapabilityUnavailable)
	}
	if err := ctx.Err(); err != nil {
		return CIResultRecord{}, err
	}
	if _, err := validateCommitSHA("expected commit", expected.Commit); err != nil {
		return CIResultRecord{}, fmt.Errorf("%w: %s", ErrCIUnattributable, err)
	}
	if _, err := validateRepository(expected.Repository); err != nil {
		return CIResultRecord{}, fmt.Errorf("%w: %s", ErrCIUnattributable, err)
	}
	if expected.CheckContext != "" {
		if _, err := ValidateSelectorValue("expected check context", expected.CheckContext); err != nil {
			return CIResultRecord{}, fmt.Errorf("%w: %s", ErrCIUnattributable, err)
		}
	}
	result := signed.Result
	if result.Provider != c.provider {
		return CIResultRecord{}, fmt.Errorf("%w: result provider %q is not the configured %q", ErrCIWrongProvider, result.Provider, c.provider)
	}
	if result.Repository != expected.Repository {
		return CIResultRecord{}, fmt.Errorf("%w: result repository %q is not the expected %q", ErrCIWrongRepository, result.Repository, expected.Repository)
	}
	if err := result.Validate(); err != nil {
		return CIResultRecord{}, err
	}
	if err := verifyCIResultSignature(c.key, signed); err != nil {
		return CIResultRecord{}, err
	}
	if result.ObservedAt.After(c.now().Add(c.maxSkew)) {
		return CIResultRecord{}, fmt.Errorf("%w: observed_at is in the future", ErrCIFutureDated)
	}
	if result.Commit != expected.Commit {
		return CIResultRecord{}, fmt.Errorf("%w: result is for %s, expected %s", ErrCIStale, result.Commit, expected.Commit)
	}
	if expected.CheckContext != "" && result.CheckContext != expected.CheckContext {
		return CIResultRecord{}, fmt.Errorf("%w: result check context %q is not the expected %q", ErrCICheckContextMismatch, result.CheckContext, expected.CheckContext)
	}
	digest, err := ciResultDigest(result)
	if err != nil {
		return CIResultRecord{}, err
	}
	key := result.key()
	if legacy, err := c.lookupLegacy(key); err == nil {
		return legacy.replay(digest)
	} else if !errors.Is(err, ErrCIResultNotFound) {
		return CIResultRecord{}, err
	}
	record := CIResultRecord{Result: result, IngestedAt: c.now(), ResultDigest: digest}
	path := filepath.Join(c.dir, key.recordName())

	encoded, err := json.Marshal(record)
	if err != nil {
		return CIResultRecord{}, fmt.Errorf("forge: ci: encode record: %w", err)
	}
	created, err := storeCIRecordExclusively(path, encoded)
	if err != nil {
		return CIResultRecord{}, fmt.Errorf("forge: ci: store result: %w", err)
	}
	if !created {
		existing, readErr := c.readRecord(path)
		if readErr != nil {
			return CIResultRecord{}, readErr
		}
		return existing.replay(digest)
	}
	return record, nil
}

func (r CIResultRecord) replay(digest string) (CIResultRecord, error) {
	if r.ResultDigest != digest {
		return CIResultRecord{}, fmt.Errorf("%w: a different result is already stored for run %q on %s (%q)", ErrCIConflict, r.Result.RunID, r.Result.Commit, r.Result.CheckContext)
	}
	r.Duplicate = true
	return r, nil
}

// storeCIRecordExclusively claims one record path atomically.
//
// It writes a complete, synced temporary file and hard-links it into place:
// link() fails with os.ErrExist when another delivery claimed the key, so
// exactly one conflicting result wins and no reader can observe a partial
// record. On a filesystem that refuses hard links the fallback is an exclusive
// create of the final path, which keeps the claim atomic at the cost of the
// rename's crash safety.
func storeCIRecordExclusively(path string, encoded []byte) (bool, error) {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".ci-result-*")
	if err != nil {
		return false, err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return false, err
	}
	if _, err := tmp.Write(encoded); err != nil {
		_ = tmp.Close()
		return false, err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return false, err
	}
	if err := tmp.Close(); err != nil {
		return false, err
	}
	if err := os.Link(tmpName, path); err != nil {
		if errors.Is(err, os.ErrExist) {
			return false, nil
		}
		created, writeErr := writeExclusive(path, encoded)
		if writeErr != nil {
			if errors.Is(writeErr, os.ErrExist) {
				return false, nil
			}
			return false, writeErr
		}
		return created, nil
	}
	return true, nil
}

// readRecord reads one stored record. A missing record reports
// ErrCIResultNotFound; an unreadable or malformed record fails closed rather
// than being overwritten.
func (c *CIIngester) readRecord(path string) (CIResultRecord, error) {
	body, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return CIResultRecord{}, ErrCIResultNotFound
		}
		return CIResultRecord{}, fmt.Errorf("forge: ci: read record: %w", err)
	}
	if len(body) > maxRecordBytes {
		return CIResultRecord{}, fmt.Errorf("forge: ci: stored record exceeds %d bytes", maxRecordBytes)
	}
	var record CIResultRecord
	if err := json.Unmarshal(body, &record); err != nil {
		return CIResultRecord{}, fmt.Errorf("forge: ci: decode stored record: %w", err)
	}
	record.Duplicate = false
	return record, nil
}

// Older filenames omitted the repository. Only the exact stored identity may
// satisfy a lookup or claim an existing delivery under that name.
func (c *CIIngester) lookupLegacy(k CIResultKey) (CIResultRecord, error) {
	sum := sha256.Sum256([]byte("esf-forge-ci-result\x00" + k.Provider + "\x00" + k.RunID + "\x00" + k.Commit + "\x00" + k.CheckContext))
	record, err := c.readRecord(filepath.Join(c.dir, hex.EncodeToString(sum[:])+".json"))
	if err == nil && record.Result.key() != k {
		return CIResultRecord{}, ErrCIResultNotFound
	}
	return record, err
}

// Lookup returns the stored result for one ingestion key.
func (c *CIIngester) Lookup(key CIResultKey) (CIResultRecord, error) {
	if c == nil || c.key == nil {
		return CIResultRecord{}, fmt.Errorf("%w: ci ingester is not configured", ErrCapabilityUnavailable)
	}
	if err := key.Validate(); err != nil {
		return CIResultRecord{}, err
	}
	if key.Provider != c.provider {
		return CIResultRecord{}, ErrCIWrongProvider
	}
	record, err := c.readRecord(filepath.Join(c.dir, key.recordName()))
	if errors.Is(err, ErrCIResultNotFound) {
		return c.lookupLegacy(key)
	}
	if err == nil && record.Result.key() != key {
		return CIResultRecord{}, ErrCIInvalidResult
	}
	return record, err
}

// ListRecords returns every stored result, ordered by provider, repository, run, commit and
// check context. It returns only the configured provider's records: one artifact
// root may host several CI ingesters and an operator must not see another
// provider's evidence as this provider's. It is the inspection surface.
func (c *CIIngester) ListRecords() ([]CIResultRecord, error) {
	if c == nil || c.key == nil {
		return nil, fmt.Errorf("%w: ci ingester is not configured", ErrCapabilityUnavailable)
	}
	entries, err := os.ReadDir(c.dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("forge: ci: list records: %w", err)
	}
	records := make([]CIResultRecord, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		record, err := c.readRecord(filepath.Join(c.dir, entry.Name()))
		if err != nil {
			return nil, err
		}
		if record.Result.Provider != c.provider {
			continue
		}
		records = append(records, record)
	}
	sort.Slice(records, func(i, j int) bool {
		a, b := records[i].Result, records[j].Result
		if a.Provider != b.Provider {
			return a.Provider < b.Provider
		}
		if a.Repository != b.Repository {
			return a.Repository < b.Repository
		}
		if a.RunID != b.RunID {
			return a.RunID < b.RunID
		}
		if a.Commit != b.Commit {
			return a.Commit < b.Commit
		}
		return a.CheckContext < b.CheckContext
	})
	return records, nil
}

// CI refusal sentinels.
var (
	ErrCIUnsigned             = errors.New("forge: ci result is unsigned")
	ErrCIInvalidSignature     = errors.New("forge: ci result signature is invalid")
	ErrCIUnattributable       = errors.New("forge: ci result is unattributable")
	ErrCIInvalidResult        = errors.New("forge: ci result is invalid")
	ErrCIStale                = errors.New("forge: ci result is for another revision")
	ErrCIConflict             = errors.New("forge: ci result conflicts with stored evidence")
	ErrCIWrongProvider        = errors.New("forge: ci result is from another provider")
	ErrCIWrongRepository      = errors.New("forge: ci result is for another repository")
	ErrCICheckContextMismatch = errors.New("forge: ci result is for another check context")
	ErrCIFutureDated          = errors.New("forge: ci result is future dated")
	ErrCIResultNotFound       = errors.New("forge: ci result not found")
)
