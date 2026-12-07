package evidence

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSignRecordsAlgorithmKeyReferenceAndDigest(t *testing.T) {
	priv := testPrivateKey(0x02)
	document, signature, err := Sign(testBundle(), SignOptions{
		PrivateKeyPath: writeTestPrivateKey(t, priv),
		KeyRef:         "factory-evidence-2026-11",
		SignedAt:       at(20),
	})
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	if signature.Algorithm != SignatureAlgorithmEd25519 {
		t.Fatalf("algorithm: %q", signature.Algorithm)
	}
	if signature.KeyID != KeyID(priv.Public().(ed25519.PublicKey)) {
		t.Fatalf("key id: %q", signature.KeyID)
	}
	if signature.KeyRef != "factory-evidence-2026-11" {
		t.Fatalf("key reference: %q", signature.KeyRef)
	}
	if signature.BundleDigest == "" || !strings.HasPrefix(signature.BundleDigest, "sha256:") {
		t.Fatalf("bundle digest: %q", signature.BundleDigest)
	}
	if !signature.SignedAt.Equal(at(20)) {
		t.Fatalf("signed at: %s", signature.SignedAt)
	}
	// The document must carry the same signature block it reports.
	var canonicalSignature Signature
	decoded, err := openDocumentForTest(document)
	if err != nil {
		t.Fatalf("open signed document: %v", err)
	}
	canonicalSignature = decoded
	if canonicalSignature.KeyID != signature.KeyID || canonicalSignature.BundleDigest != signature.BundleDigest {
		t.Fatalf("document signature differs from the returned one: %+v vs %+v", canonicalSignature, signature)
	}
}

func TestSignDefaultsKeyReferenceAndSignsRolledBackBundle(t *testing.T) {
	priv := testPrivateKey(0x02)
	document, signature, err := Sign(rolledBackBundle(), SignOptions{
		PrivateKeyPath: writeTestPrivateKey(t, priv),
		SignedAt:       at(20),
	})
	if err != nil {
		t.Fatalf("sign rolled-back bundle: %v", err)
	}
	if signature.KeyRef != signature.KeyID {
		t.Fatalf("default key reference is not the key id: %q vs %q", signature.KeyRef, signature.KeyID)
	}
	result, err := Verify(document, VerifyOptions{PublicKeys: []ed25519.PublicKey{testPublicKey(0x02)}})
	if err != nil {
		t.Fatalf("verify rolled-back bundle: %v", err)
	}
	if !result.RolledBack || result.FinalState != FinalStateRolledBack {
		t.Fatalf("verdict lost the rollback: %+v", result)
	}
}

func TestSignFailsClosedWithoutAUsableKey(t *testing.T) {
	if _, _, err := Sign(testBundle(), SignOptions{}); !errors.Is(err, ErrMissingSigningKey) {
		t.Fatalf("missing key: %v", err)
	}
	if _, _, err := Sign(testBundle(), SignOptions{PrivateKeyPath: "relative/key.pem"}); !errors.Is(err, ErrInvalidSigningKey) {
		t.Fatalf("relative key path: %v", err)
	}
	if _, _, err := Sign(testBundle(), SignOptions{PrivateKeyPath: filepath.Join(t.TempDir(), "absent.pem")}); !errors.Is(err, ErrInvalidSigningKey) {
		t.Fatalf("absent key file: %v", err)
	}

	// secretfile refuses a key that another local user could read.
	loose := writeTestPrivateKey(t, testPrivateKey(0x02))
	if err := os.Chmod(loose, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Sign(testBundle(), SignOptions{PrivateKeyPath: loose}); err == nil || !strings.Contains(err.Error(), "permissions") {
		t.Fatalf("group-readable key was accepted: %v", err)
	}

	// A syntactically valid but wrong PEM must be refused, never partially used.
	wrongPEM := filepath.Join(t.TempDir(), "wrong.pem")
	if err := os.WriteFile(wrongPEM, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: []byte("not a private key")}), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Sign(testBundle(), SignOptions{PrivateKeyPath: wrongPEM}); !errors.Is(err, ErrInvalidSigningKey) {
		t.Fatalf("wrong PEM: %v", err)
	}
}

func TestSignRejectsAnInvalidBundleBeforeWriting(t *testing.T) {
	b := testBundle()
	b.TaskHash = ""
	if _, _, err := Sign(b, SignOptions{
		PrivateKeyPath: writeTestPrivateKey(t, testPrivateKey(0x01)),
		SignedAt:       at(20),
	}); !errors.Is(err, ErrInvalidBundle) {
		t.Fatalf("invalid bundle signed: %v", err)
	}
}

func TestSignAndWritePublishesAnOwnerOnlyBundle(t *testing.T) {
	path := filepath.Join(t.TempDir(), "changes", "chg-0001", "evidence.json")
	signature, err := SignAndWrite(path, testBundle(), SignOptions{
		PrivateKeyPath: writeTestPrivateKey(t, testPrivateKey(0x01)),
		KeyRef:         "factory-evidence-2026-12",
		SignedAt:       at(20),
	})
	if err != nil {
		t.Fatalf("sign and write: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("bundle mode is %04o, want 0600", info.Mode().Perm())
	}
	if signature.KeyID == "" {
		t.Fatal("no key id recorded")
	}
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("atomic write left temporary files: %v", entries)
	}
	if _, err := VerifyFile(path, VerifyOptions{PublicKeyPath: writeTestPublicKey(t, testPublicKey(0x01))}); err != nil {
		t.Fatalf("verify written bundle: %v", err)
	}
}

func TestWriteFileRejectsUnusableDocuments(t *testing.T) {
	document, _ := signTestBundle(t, testBundle())
	if err := WriteFile("relative/evidence.json", document); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("relative output path: %v", err)
	}

	unsigned, err := Marshal(testBundle())
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteFile(filepath.Join(t.TempDir(), "evidence.json"), unsigned); !errors.Is(err, ErrMissingSignature) {
		t.Fatalf("unsigned document: %v", err)
	}
}

func TestSigningAndVerificationErrorsNeverCarryKeyMaterial(t *testing.T) {
	priv := testPrivateKey(0x04)
	keyPath := writeTestPrivateKey(t, priv)
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	seed := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x04}, ed25519.SeedSize))
	seedBase64 := base64.StdEncoding.EncodeToString(seed.Seed())

	document, signature, err := Sign(testBundle(), SignOptions{PrivateKeyPath: keyPath, SignedAt: at(20)})
	if err != nil {
		t.Fatal(err)
	}
	for label, value := range map[string][]byte{"document": document, "pem": keyPEM} {
		if bytes.Contains(value, []byte("PRIVATE KEY")) && label != "pem" {
			t.Fatalf("%s contains private-key material", label)
		}
	}
	if bytes.Contains(document, []byte(seedBase64)) {
		t.Fatal("signed document contains the private key seed")
	}

	// A failing verification error names the key id, never the key bytes.
	_, err = Verify(document, VerifyOptions{PublicKeys: []ed25519.PublicKey{testPublicKey(0x05)}})
	if err == nil {
		t.Fatal("bundle verified under the wrong key")
	}
	for _, forbidden := range []string{string(keyPEM), seedBase64, "PRIVATE KEY"} {
		if strings.Contains(err.Error(), forbidden) {
			t.Fatalf("verification error contains key material: %v", err)
		}
	}
	if !strings.Contains(err.Error(), signature.KeyID) {
		t.Fatalf("error does not name the signing key id: %v", err)
	}
}

// openDocumentForTest decodes the signature block of a signed document.
func openDocumentForTest(document []byte) (Signature, error) {
	_, signature, err := openDocument(document)
	return signature, err
}

func TestSignRedactsOperatorRegisteredSecrets(t *testing.T) {
	secret := "literal-secret-value-1234"
	b := testBundle()
	b.Deploy.Detail = "adapter said " + secret
	document, _, err := Sign(b, SignOptions{
		PrivateKeyPath: writeTestPrivateKey(t, testPrivateKey(0x01)),
		SignedAt:       at(20),
		Secrets:        []string{secret},
	})
	if err != nil {
		t.Fatalf("sign with registered secret: %v", err)
	}
	if bytes.Contains(document, []byte(secret)) {
		t.Fatal("signed document contains the operator-registered secret")
	}
	if !bytes.Contains(document, []byte(RedactionMask)) {
		t.Fatal("registered secret was not masked")
	}
	if _, err := Verify(document, VerifyOptions{PublicKeys: []ed25519.PublicKey{testPublicKey(0x01)}}); err != nil {
		t.Fatalf("redacted bundle does not verify: %v", err)
	}
}
