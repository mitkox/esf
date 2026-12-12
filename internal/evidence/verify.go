package evidence

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// VerifyOptions configures one offline verification.
type VerifyOptions struct {
	// PublicKeyPath is a PEM file, an OpenSSH "ssh-ed25519 ..." line, or "-"
	// for stdin. The file may hold several public keys so a rotated key and
	// the retained old key can verify their own bundles.
	PublicKeyPath string
	// PublicKeys are already parsed keys, for callers that hold them in
	// memory. Supplying neither this nor PublicKeyPath fails closed.
	PublicKeys []ed25519.PublicKey
	// AttachmentRoot, when set, makes verification recompute every attachment
	// digest under this directory. Without it, only the signed digests are
	// checked.
	AttachmentRoot string
}

// VerifyResult is the verdict detail printed by the CLI. It contains no secret
// and no free-form bundle content beyond bounded identifiers.
type VerifyResult struct {
	SchemaVersion       string
	ChangeID            string
	Repository          string
	FinalState          FinalState
	BundleDigest        string
	KeyID               string
	KeyRef              string
	SignedAt            time.Time
	Approvals           int
	CurrentApprovals    int
	MergeOperationID    string
	MergeRevision       string
	MergeCommit         string
	DeployOperationID   string
	DeployTarget        string
	DeployEnvironment   string
	DeployRevision      string
	DeployPriorRevision string
	DeployGeneration    int64
	DeployedRevision    string
	RolledBack          bool
	RollbackOperationID string
	RollbackRevision    string
	RollbackClass       RollbackClass
	Attachments         int
	AttachmentsVerified int
	NonClaims           []string
}

// Verify checks a bundle document against the supplied public key material and
// returns its verdict. It is offline: it reads no network service and no
// private key.
func Verify(data []byte, opts VerifyOptions) (VerifyResult, error) {
	switch {
	case len(data) == 0:
		return VerifyResult{}, fmt.Errorf("%w: the bundle document is empty", ErrInvalidBundle)
	case int64(len(data)) > MaxBundleBytes:
		return VerifyResult{}, fmt.Errorf("%w: the bundle document exceeds %d bytes", ErrInvalidBundle, MaxBundleBytes)
	}

	bundleBytes, signature, err := openDocument(data)
	if err != nil {
		return VerifyResult{}, err
	}
	version, err := documentSchemaVersion(bundleBytes)
	if err != nil {
		return VerifyResult{}, err
	}

	if signature.Algorithm != SignatureAlgorithmEd25519 {
		return VerifyResult{}, fmt.Errorf("%w: %q; this binary verifies %q only", ErrUnsupportedSignatureAlgorithm, signature.Algorithm, SignatureAlgorithmEd25519)
	}
	if !digestPattern.MatchString(signature.KeyID) {
		return VerifyResult{}, fmt.Errorf("%w: the signature has no valid key id", ErrInvalidSignature)
	}
	if !keyRefPattern.MatchString(signature.KeyRef) {
		return VerifyResult{}, fmt.Errorf("%w: the signature has no valid key reference", ErrInvalidSignature)
	}
	if signature.SignedAt.IsZero() {
		return VerifyResult{}, fmt.Errorf("%w: the signature has no signing time", ErrInvalidSignature)
	}
	computedDigest := digestOfBytes(bundleBytes)
	if signature.BundleDigest != computedDigest {
		return VerifyResult{}, fmt.Errorf("%w: the document canonicalizes to %s but the signature covers %s; the bundle was modified after signing",
			ErrTamperedBundle, computedDigest, signature.BundleDigest)
	}

	publicKeys, err := verificationKeys(opts)
	if err != nil {
		return VerifyResult{}, err
	}
	publicKey := selectPublicKey(publicKeys, signature.KeyID)
	if publicKey == nil {
		available := make([]string, 0, len(publicKeys))
		for _, key := range publicKeys {
			available = append(available, KeyID(key))
		}
		sort.Strings(available)
		return VerifyResult{}, fmt.Errorf("%w: the bundle was signed by %s; supplied keys are %s. Retain the old public key during rotation or pass the key that signed this bundle",
			ErrUnknownSigningKey, signature.KeyID, strings.Join(available, ", "))
	}

	message, err := signingMessage(signingPayload{
		Algorithm:     signature.Algorithm,
		SchemaVersion: version,
		BundleDigest:  signature.BundleDigest,
		KeyID:         signature.KeyID,
		KeyRef:        signature.KeyRef,
		SignedAt:      signature.SignedAt.UTC().Format(time.RFC3339Nano),
	})
	if err != nil {
		return VerifyResult{}, err
	}
	signatureValue, err := base64.StdEncoding.DecodeString(signature.Value)
	if err != nil || len(signatureValue) != ed25519.SignatureSize {
		return VerifyResult{}, fmt.Errorf("%w: the signature value is not a %d-byte Ed25519 signature", ErrInvalidSignature, ed25519.SignatureSize)
	}
	if !ed25519.Verify(publicKey, message, signatureValue) {
		return VerifyResult{}, fmt.Errorf("%w: key %s did not sign this canonical bundle", ErrInvalidSignature, signature.KeyID)
	}

	var bundle Bundle
	if err := decodeStrictBundle(bundleBytes, &bundle); err != nil {
		return VerifyResult{}, fmt.Errorf("%w: %v", ErrInvalidBundle, err)
	}
	currentApprovals, err := bundle.validateAndCountApprovals()
	if err != nil {
		return VerifyResult{}, err
	}

	result := VerifyResult{
		SchemaVersion:    bundle.SchemaVersion,
		ChangeID:         bundle.Change.ID,
		Repository:       bundle.Change.Repository,
		FinalState:       bundle.Change.FinalState,
		BundleDigest:     signature.BundleDigest,
		KeyID:            signature.KeyID,
		KeyRef:           signature.KeyRef,
		SignedAt:         signature.SignedAt.UTC(),
		Approvals:        len(bundle.Approvals),
		CurrentApprovals: currentApprovals,
		RolledBack:       bundle.Change.FinalState == FinalStateRolledBack,
		Attachments:      len(bundle.Attachments),
		NonClaims:        append([]string(nil), bundle.NonClaims...),
	}
	if bundle.Merge != nil {
		result.MergeOperationID = bundle.Merge.OperationID
		result.MergeRevision = bundle.Merge.Revision
		result.MergeCommit = bundle.Merge.MergeCommit
	}
	if bundle.Deploy != nil {
		result.DeployOperationID = bundle.Deploy.OperationID
		result.DeployTarget = bundle.Deploy.Target
		result.DeployEnvironment = bundle.Deploy.Environment
		result.DeployRevision = bundle.Deploy.Revision
		result.DeployPriorRevision = bundle.Deploy.PriorRevision
		result.DeployGeneration = bundle.Deploy.ObservedGeneration
		result.DeployedRevision = bundle.Deploy.ObservedRevision
		if result.DeployedRevision == "" {
			result.DeployedRevision = bundle.Deploy.Revision
		}
	}
	if bundle.Rollback != nil {
		result.RollbackOperationID = bundle.Rollback.OperationID
		result.RollbackRevision = bundle.Rollback.RestoredRevision
		result.RollbackClass = bundle.Rollback.RollbackClass
	}
	if opts.AttachmentRoot != "" {
		verified, err := VerifyAttachments(bundle, opts.AttachmentRoot)
		if err != nil {
			return VerifyResult{}, err
		}
		result.AttachmentsVerified = verified
	}
	return result, nil
}

// VerifyFile bounds, reads and verifies one bundle document.
func VerifyFile(path string, opts VerifyOptions) (VerifyResult, error) {
	if strings.TrimSpace(path) == "" {
		return VerifyResult{}, fmt.Errorf("%w: a bundle path is required", ErrInvalidPath)
	}
	info, err := os.Stat(path)
	if err != nil {
		return VerifyResult{}, fmt.Errorf("evidence: read bundle %s: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return VerifyResult{}, fmt.Errorf("%w: bundle %s is not a regular file", ErrInvalidPath, path)
	}
	if info.Size() == 0 || info.Size() > MaxBundleBytes {
		return VerifyResult{}, fmt.Errorf("%w: bundle %s is %d bytes; the supported range is 1..%d", ErrInvalidBundle, path, info.Size(), MaxBundleBytes)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return VerifyResult{}, fmt.Errorf("evidence: read bundle %s: %w", path, err)
	}
	return Verify(data, opts)
}

// VerifyAttachments recomputes the digest of every recorded attachment under
// root and returns how many files it checked.
func VerifyAttachments(b Bundle, root string) (int, error) {
	if strings.TrimSpace(root) == "" {
		return 0, fmt.Errorf("%w: an attachment root is required to verify attachment contents", ErrInvalidPath)
	}
	directory, err := os.OpenRoot(root)
	if err != nil {
		return 0, fmt.Errorf("evidence: open attachment root %s: %w", root, err)
	}
	defer directory.Close()

	verified := 0
	for _, attachment := range b.Attachments {
		if err := validateAttachmentPath(attachment.Path); err != nil {
			return verified, fmt.Errorf("%w: %v", ErrInvalidAttachmentPath, err)
		}
		file, err := directory.Open(filepath.FromSlash(attachment.Path))
		if err != nil {
			return verified, fmt.Errorf("evidence: open attachment %q under %s: %w", attachment.Path, root, err)
		}
		info, err := file.Stat()
		if err != nil {
			file.Close()
			return verified, fmt.Errorf("evidence: stat attachment %q: %w", attachment.Path, err)
		}
		if !info.Mode().IsRegular() {
			file.Close()
			return verified, fmt.Errorf("%w: attachment %q is not a regular file", ErrAttachmentMismatch, attachment.Path)
		}
		if info.Size() != attachment.Size {
			file.Close()
			return verified, fmt.Errorf("%w: attachment %q is %d bytes but the bundle records %d", ErrAttachmentMismatch, attachment.Path, info.Size(), attachment.Size)
		}
		if info.Size() > MaxAttachmentBytes {
			file.Close()
			return verified, fmt.Errorf("%w: attachment %q exceeds %d bytes", ErrAttachmentMismatch, attachment.Path, MaxAttachmentBytes)
		}
		hash := sha256.New()
		written, copyErr := io.Copy(hash, io.LimitReader(file, MaxAttachmentBytes+1))
		closeErr := file.Close()
		if copyErr != nil {
			return verified, fmt.Errorf("evidence: hash attachment %q: %w", attachment.Path, copyErr)
		}
		if closeErr != nil {
			return verified, fmt.Errorf("evidence: close attachment %q: %w", attachment.Path, closeErr)
		}
		if written != attachment.Size {
			return verified, fmt.Errorf("%w: attachment %q hashed %d bytes but the bundle records %d", ErrAttachmentMismatch, attachment.Path, written, attachment.Size)
		}
		digest := "sha256:" + hex.EncodeToString(hash.Sum(nil))
		if digest != attachment.Digest {
			return verified, fmt.Errorf("%w: attachment %q hashes to %s but the bundle records %s", ErrAttachmentMismatch, attachment.Path, digest, attachment.Digest)
		}
		verified++
	}
	return verified, nil
}

// ParsePublicKeys parses one or more Ed25519 public keys from PEM blocks or
// OpenSSH "ssh-ed25519" lines.
func ParsePublicKeys(data []byte) ([]ed25519.PublicKey, error) {
	if len(data) == 0 {
		return nil, fmt.Errorf("%w: the public key file is empty", ErrInvalidPublicKey)
	}
	if int64(len(data)) > MaxKeyFileBytes {
		return nil, fmt.Errorf("%w: the public key file exceeds %d bytes", ErrInvalidPublicKey, MaxKeyFileBytes)
	}
	var keys []ed25519.PublicKey
	remaining := data
	for {
		block, rest := pem.Decode(remaining)
		if block == nil {
			break
		}
		remaining = rest
		if block.Type != "PUBLIC KEY" {
			return nil, fmt.Errorf("%w: unsupported PEM block %q; supply a PKIX PUBLIC KEY or an ssh-ed25519 line", ErrInvalidPublicKey, block.Type)
		}
		parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%w: parse PEM public key: %v", ErrInvalidPublicKey, err)
		}
		publicKey, ok := parsed.(ed25519.PublicKey)
		if !ok {
			return nil, fmt.Errorf("%w: the PEM public key is not Ed25519", ErrInvalidPublicKey)
		}
		keys = append(keys, publicKey)
	}
	for _, line := range strings.Split(string(remaining), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !strings.HasPrefix(line, "ssh-ed25519 ") {
			return nil, fmt.Errorf("%w: unrecognized public key line %q", ErrInvalidPublicKey, truncateKeyLine(line))
		}
		publicKey, err := parseOpenSSHEd25519(line)
		if err != nil {
			return nil, err
		}
		keys = append(keys, publicKey)
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("%w: no Ed25519 public keys found", ErrInvalidPublicKey)
	}
	return keys, nil
}

// LoadPublicKeys reads a public-key ring. The path "-" reads stdin.
func LoadPublicKeys(path string) ([]ed25519.PublicKey, error) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return nil, fmt.Errorf("%w: pass a public key path or - for stdin", ErrMissingPublicKey)
	}
	if trimmed != path {
		return nil, fmt.Errorf("%w: public key path %q has surrounding whitespace", ErrInvalidPublicKey, path)
	}
	if trimmed == "-" {
		data, err := readBounded(os.Stdin, MaxKeyFileBytes)
		if err != nil {
			return nil, fmt.Errorf("%w: read public keys from stdin: %v", ErrInvalidPublicKey, err)
		}
		return ParsePublicKeys(data)
	}
	info, err := os.Stat(trimmed)
	if err != nil {
		return nil, fmt.Errorf("%w: read public key file %s: %v", ErrInvalidPublicKey, trimmed, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: public key file %s is not a regular file", ErrInvalidPublicKey, trimmed)
	}
	if info.Size() == 0 || info.Size() > MaxKeyFileBytes {
		return nil, fmt.Errorf("%w: public key file %s is %d bytes; the supported range is 1..%d", ErrInvalidPublicKey, trimmed, info.Size(), MaxKeyFileBytes)
	}
	data, err := os.ReadFile(trimmed)
	if err != nil {
		return nil, fmt.Errorf("%w: read public key file %s: %v", ErrInvalidPublicKey, trimmed, err)
	}
	return ParsePublicKeys(data)
}

// verificationKeys merges the in-memory keys and the configured key ring.
func verificationKeys(opts VerifyOptions) ([]ed25519.PublicKey, error) {
	keys := make([]ed25519.PublicKey, 0, len(opts.PublicKeys))
	for _, key := range opts.PublicKeys {
		if len(key) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("%w: supplied public key is %d bytes, want %d", ErrInvalidPublicKey, len(key), ed25519.PublicKeySize)
		}
		keys = append(keys, key)
	}
	if strings.TrimSpace(opts.PublicKeyPath) != "" {
		loaded, err := LoadPublicKeys(opts.PublicKeyPath)
		if err != nil {
			return nil, err
		}
		keys = append(keys, loaded...)
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("%w: pass --public-key <path|-> with the factory's verification key", ErrMissingPublicKey)
	}
	return keys, nil
}

func selectPublicKey(keys []ed25519.PublicKey, keyID string) ed25519.PublicKey {
	for _, key := range keys {
		if KeyID(key) == keyID {
			return key
		}
	}
	return nil
}

// documentSchemaVersion reads the bundle's version before any semantic decode,
// so an unknown schema produces the migration error rather than a field error
// from a schema it was not written against.
func documentSchemaVersion(bundleBytes []byte) (string, error) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(bundleBytes, &top); err != nil {
		return "", fmt.Errorf("%w: the bundle is not a JSON object: %v", ErrInvalidBundle, err)
	}
	raw, ok := top["schema_version"]
	if !ok {
		return "", fmt.Errorf("%w: the bundle has no schema_version; this binary verifies %q only and will not guess an older schema", ErrUnsupportedSchemaVersion, SchemaVersion)
	}
	var version string
	if err := json.Unmarshal(raw, &version); err != nil {
		return "", fmt.Errorf("%w: the bundle schema_version is not a string: %v", ErrUnsupportedSchemaVersion, err)
	}
	if version != SchemaVersion {
		return "", fmt.Errorf("%w: the bundle schema is %q; this binary verifies %q only. Migration rule: verify and re-sign with the binary that wrote the bundle, or run the documented migration; an unknown version is never read as v1 (docs/adr/0013-signed-change-evidence.md)",
			ErrUnsupportedSchemaVersion, version, SchemaVersion)
	}
	return version, nil
}

func parseOpenSSHEd25519(line string) (ed25519.PublicKey, error) {
	fields := strings.Fields(line)
	if len(fields) < 2 || fields[0] != "ssh-ed25519" {
		return nil, fmt.Errorf("%w: malformed ssh-ed25519 line", ErrInvalidPublicKey)
	}
	blob, err := base64.StdEncoding.DecodeString(fields[1])
	if err != nil {
		return nil, fmt.Errorf("%w: decode ssh-ed25519 key: %v", ErrInvalidPublicKey, err)
	}
	reader := bytes.NewReader(blob)
	readField := func() ([]byte, error) {
		var length uint32
		if err := binary.Read(reader, binary.BigEndian, &length); err != nil {
			return nil, err
		}
		if length > 1024 {
			return nil, errors.New("key field is unreasonably large")
		}
		field := make([]byte, length)
		if _, err := io.ReadFull(reader, field); err != nil {
			return nil, err
		}
		return field, nil
	}
	algorithm, err := readField()
	if err != nil || string(algorithm) != "ssh-ed25519" {
		return nil, fmt.Errorf("%w: ssh-ed25519 line names a different algorithm", ErrInvalidPublicKey)
	}
	key, err := readField()
	if err != nil {
		return nil, fmt.Errorf("%w: truncated ssh-ed25519 key", ErrInvalidPublicKey)
	}
	if len(key) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%w: ssh-ed25519 key is %d bytes, want %d", ErrInvalidPublicKey, len(key), ed25519.PublicKeySize)
	}
	if reader.Len() != 0 {
		return nil, fmt.Errorf("%w: trailing data in ssh-ed25519 key", ErrInvalidPublicKey)
	}
	return ed25519.PublicKey(key), nil
}

func readBounded(reader io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(reader, limit+1))
	if err != nil {
		return nil, err
	}
	if len(data) == 0 {
		return nil, errors.New("input is empty")
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("input exceeds %d bytes", limit)
	}
	return data, nil
}

func truncateKeyLine(line string) string {
	if len(line) <= 48 {
		return line
	}
	return line[:48] + "..."
}
