package evidence

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/mitkox/esf/internal/secretfile"
)

// SignOptions configures one bundle signature.
type SignOptions struct {
	// PrivateKeyPath is the absolute path of the factory-held Ed25519 private
	// key file (PKCS#8 PEM). It is read through internal/secretfile, so the
	// file must be owner-only and must not be a symlink.
	PrivateKeyPath string
	// KeyRef is the operator's stable label for the key, stored in the
	// signature block and recorded on verification. It defaults to the key id.
	KeyRef string
	// SignedAt is the signing time. Zero means time.Now().UTC().
	SignedAt time.Time
	// Secrets are literal secret values the operator registers for redaction
	// in addition to the built-in credential-shaped rules.
	Secrets []string
}

// The signed payload is domain separated and includes every signature-block
// field except the signature value itself, so swapping the algorithm or key
// reference cannot leave an otherwise valid signature behind.
const signingDomain = "esf.change-evidence/signature/v1\n"

var keyRefPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:@#-]{0,127}$`)

// signingPayload is the canonical structure the Ed25519 signature covers.
type signingPayload struct {
	Algorithm     string `json:"algorithm"`
	SchemaVersion string `json:"schema_version"`
	BundleDigest  string `json:"bundle_digest"`
	KeyID         string `json:"key_id"`
	KeyRef        string `json:"key_ref"`
	SignedAt      string `json:"signed_at"`
}

// Sign validates the bundle, redacts it, canonicalizes it, signs the canonical
// bytes with the factory-held Ed25519 key and returns the complete document
// (bundle plus signature block) and the signature it recorded.
//
// A missing or unusable private key fails closed before anything is written,
// and no key material appears in the returned bytes or in an error.
func Sign(b Bundle, opts SignOptions) ([]byte, Signature, error) {
	priv, err := LoadSigningKey(opts.PrivateKeyPath)
	if err != nil {
		return nil, Signature{}, err
	}
	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok {
		return nil, Signature{}, fmt.Errorf("%w: signing key is not an Ed25519 key", ErrInvalidSigningKey)
	}

	keyRef := strings.TrimSpace(opts.KeyRef)
	if keyRef == "" {
		keyRef = KeyID(pub)
	}
	if !keyRefPattern.MatchString(keyRef) {
		return nil, Signature{}, fmt.Errorf("%w: key reference %q must be a stable operator label (letters, digits, '.', '_' and '-')", ErrInvalidSigningKey, keyRef)
	}
	if RedactText(keyRef) != keyRef {
		return nil, Signature{}, fmt.Errorf("%w: key reference contains a credential-shaped value; choose a stable operator label", ErrInvalidSigningKey)
	}

	canonical, err := marshalBundle(b, opts.Secrets)
	if err != nil {
		return nil, Signature{}, err
	}
	signedAt := opts.SignedAt
	if signedAt.IsZero() {
		signedAt = time.Now().UTC()
	}
	return sealDocument(canonical, priv, keyRef, signedAt)
}

// SignAndWrite signs b and atomically writes the document to path, which must
// be absolute. The file is owner-only; a partial document is never published.
func SignAndWrite(path string, b Bundle, opts SignOptions) (Signature, error) {
	document, signature, err := Sign(b, opts)
	if err != nil {
		return Signature{}, err
	}
	if err := WriteFile(path, document); err != nil {
		return Signature{}, err
	}
	return signature, nil
}

// WriteFile atomically publishes an already signed bundle document at an
// absolute path. The document must be valid JSON carrying a structurally valid
// signature block. This function does not verify the signature (it has no
// public key), but it refuses an unsigned or malformed document.
func WriteFile(path string, document []byte) error {
	if strings.TrimSpace(path) == "" || strings.TrimSpace(path) != path || !filepath.IsAbs(path) {
		return fmt.Errorf("%w: bundle output path %q must be absolute", ErrInvalidPath, path)
	}
	if len(document) == 0 || int64(len(document)) > MaxDocumentBytes {
		return fmt.Errorf("%w: bundle document must be between 1 and %d bytes", ErrInvalidBundle, MaxDocumentBytes)
	}
	canonical, err := Canonicalize(document)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidBundle, err)
	}
	if _, _, err := openDocument(canonical); err != nil {
		return err
	}

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("evidence: create bundle directory %s: %w", dir, err)
	}
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() {
			return fmt.Errorf("%w: %s exists and is not a regular file", ErrInvalidPath, path)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("evidence: stat bundle path %s: %w", path, err)
	}

	// Publish complete files atomically: an auditor must never observe a
	// truncated bundle while a retry replaces it.
	temporary, err := os.CreateTemp(dir, ".evidence-bundle-*")
	if err != nil {
		return fmt.Errorf("evidence: stage bundle in %s: %w", dir, err)
	}
	temporaryPath := temporary.Name()
	defer os.Remove(temporaryPath)
	if err := temporary.Chmod(0o600); err != nil {
		temporary.Close()
		return fmt.Errorf("evidence: set bundle permissions: %w", err)
	}
	if _, err := temporary.Write(canonical); err != nil {
		temporary.Close()
		return fmt.Errorf("evidence: write bundle: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		temporary.Close()
		return fmt.Errorf("evidence: sync bundle: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("evidence: close bundle: %w", err)
	}
	if err := os.Rename(temporaryPath, path); err != nil {
		return fmt.Errorf("evidence: publish bundle %s: %w", path, err)
	}
	if directory, err := os.Open(dir); err == nil {
		_ = directory.Sync()
		_ = directory.Close()
	}
	return nil
}

// LoadSigningKey reads and parses an Ed25519 private key from an absolute,
// owner-only PKCS#8 PEM file.
func LoadSigningKey(path string) (ed25519.PrivateKey, error) {
	if strings.TrimSpace(path) == "" {
		return nil, fmt.Errorf("%w: provide the absolute path of the factory-held Ed25519 private key file", ErrMissingSigningKey)
	}
	if strings.TrimSpace(path) != path || !filepath.IsAbs(path) {
		return nil, fmt.Errorf("%w: signing key path %q must be absolute", ErrInvalidSigningKey, path)
	}
	data, err := secretfile.Read(path, MaxKeyFileBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: read signing key %s: %v", ErrInvalidSigningKey, path, err)
	}
	block, rest := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("%w: %s is not PEM-encoded", ErrInvalidSigningKey, path)
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, fmt.Errorf("%w: %s contains more than one PEM block", ErrInvalidSigningKey, path)
	}
	if block.Type != "PRIVATE KEY" {
		return nil, fmt.Errorf("%w: %s holds PEM block %q; an Ed25519 PKCS#8 \"PRIVATE KEY\" block is required (openssl genpkey -algorithm ed25519)", ErrInvalidSigningKey, path, block.Type)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%w: parse signing key %s: %v", ErrInvalidSigningKey, path, err)
	}
	key, ok := parsed.(ed25519.PrivateKey)
	if !ok || len(key) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("%w: signing key %s is not an Ed25519 private key", ErrInvalidSigningKey, path)
	}
	return key, nil
}

// EncodePublicKeyPEM returns the PKIX PEM encoding of an Ed25519 public key.
// It is how the factory publishes the verification key an operator keeps.
func EncodePublicKeyPEM(pub ed25519.PublicKey) ([]byte, error) {
	if len(pub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%w: public key must be %d bytes", ErrInvalidPublicKey, ed25519.PublicKeySize)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, fmt.Errorf("%w: marshal public key: %v", ErrInvalidPublicKey, err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), nil
}

// KeyID returns the stable sha256:<hex> id of an Ed25519 public key. A bundle
// records the id of the key that signed it, so a rotated key ring can select
// the right key without the private key being present.
func KeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// sealDocument signs canonical bundle bytes and returns the complete document.
// It deliberately does not validate the bundle: the verifier must reject an
// invalid bundle even when a key holder signed it.
func sealDocument(canonicalBundle []byte, priv ed25519.PrivateKey, keyRef string, signedAt time.Time) ([]byte, Signature, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, Signature{}, fmt.Errorf("%w: signing key is unusable", ErrInvalidSigningKey)
	}
	canonical, err := Canonicalize(canonicalBundle)
	if err != nil {
		return nil, Signature{}, fmt.Errorf("%w: bundle bytes are not valid JSON: %v", ErrInvalidBundle, err)
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(canonical, &top); err != nil {
		return nil, Signature{}, fmt.Errorf("%w: bundle is not a JSON object: %v", ErrInvalidBundle, err)
	}
	versionRaw, ok := top["schema_version"]
	if !ok {
		return nil, Signature{}, fmt.Errorf("%w: bundle has no schema_version", ErrUnsupportedSchemaVersion)
	}
	var version string
	if err := json.Unmarshal(versionRaw, &version); err != nil {
		return nil, Signature{}, fmt.Errorf("%w: bundle schema_version is not a string: %v", ErrUnsupportedSchemaVersion, err)
	}
	if version != SchemaVersion {
		return nil, Signature{}, fmt.Errorf("%w: bundle schema is %q; this binary signs %q only", ErrUnsupportedSchemaVersion, version, SchemaVersion)
	}

	pub := priv.Public().(ed25519.PublicKey)
	signature := Signature{
		Algorithm:    SignatureAlgorithmEd25519,
		KeyID:        KeyID(pub),
		KeyRef:       keyRef,
		SignedAt:     signedAt.UTC(),
		BundleDigest: digestOfBytes(canonical),
	}
	message, err := signingMessage(signingPayload{
		Algorithm:     signature.Algorithm,
		SchemaVersion: version,
		BundleDigest:  signature.BundleDigest,
		KeyID:         signature.KeyID,
		KeyRef:        signature.KeyRef,
		SignedAt:      signature.SignedAt.Format(time.RFC3339Nano),
	})
	if err != nil {
		return nil, Signature{}, err
	}
	signature.Value = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, message))

	signatureRaw, err := json.Marshal(signature)
	if err != nil {
		return nil, Signature{}, fmt.Errorf("evidence: encode signature: %w", err)
	}
	canonicalSignature, err := Canonicalize(signatureRaw)
	if err != nil {
		return nil, Signature{}, fmt.Errorf("evidence: canonicalize signature: %w", err)
	}
	top["signature"] = canonicalSignature
	document, err := json.Marshal(top)
	if err != nil {
		return nil, Signature{}, fmt.Errorf("evidence: encode signed document: %w", err)
	}
	return document, signature, nil
}

// openDocument splits a signed document into the canonical bundle bytes and
// the signature block. It is the single parser the signer and verifier share.
func openDocument(document []byte) ([]byte, Signature, error) {
	canonical, err := Canonicalize(document)
	if err != nil {
		return nil, Signature{}, fmt.Errorf("%w: %v", ErrInvalidBundle, err)
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(canonical, &top); err != nil {
		return nil, Signature{}, fmt.Errorf("%w: document is not a JSON object: %v", ErrInvalidBundle, err)
	}
	signatureRaw, ok := top["signature"]
	if !ok {
		return nil, Signature{}, fmt.Errorf("%w: document has no signature block", ErrMissingSignature)
	}
	delete(top, "signature")

	var signature Signature
	decoder := json.NewDecoder(bytes.NewReader(signatureRaw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&signature); err != nil {
		return nil, Signature{}, fmt.Errorf("%w: malformed signature block: %v", ErrInvalidSignature, err)
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return nil, Signature{}, fmt.Errorf("%w: signature block has trailing data", ErrInvalidSignature)
	}
	bundleBytes, err := json.Marshal(top)
	if err != nil {
		return nil, Signature{}, fmt.Errorf("%w: encode bundle for verification: %v", ErrInvalidBundle, err)
	}
	return bundleBytes, signature, nil
}

func signingMessage(payload signingPayload) ([]byte, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("evidence: encode signing payload: %w", err)
	}
	canonical, err := Canonicalize(raw)
	if err != nil {
		return nil, fmt.Errorf("evidence: canonicalize signing payload: %w", err)
	}
	message := make([]byte, 0, len(signingDomain)+len(canonical))
	message = append(message, signingDomain...)
	message = append(message, canonical...)
	return message, nil
}
