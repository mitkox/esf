package evidence

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// documentMap decodes a signed document without losing integer lexemes, so a
// tampering test changes exactly one value.
func documentMap(t *testing.T, document []byte) map[string]any {
	t.Helper()
	decoder := json.NewDecoder(bytes.NewReader(document))
	decoder.UseNumber()
	var doc map[string]any
	if err := decoder.Decode(&doc); err != nil {
		t.Fatalf("decode signed document: %v", err)
	}
	return doc
}

func object(t *testing.T, parent map[string]any, key string) map[string]any {
	t.Helper()
	value, ok := parent[key].(map[string]any)
	if !ok {
		t.Fatalf("%q is not an object", key)
	}
	return value
}

func array(t *testing.T, parent map[string]any, key string) []any {
	t.Helper()
	value, ok := parent[key].([]any)
	if !ok {
		t.Fatalf("%q is not an array", key)
	}
	return value
}

func remarshal(t *testing.T, doc map[string]any) []byte {
	t.Helper()
	data, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("remarshal tampered document: %v", err)
	}
	return data
}

func TestVerificationRejectsTamperedBundleFields(t *testing.T) {
	pub := testPublicKey(0x01)
	cases := []struct {
		name   string
		bundle Bundle
		mutate func(map[string]any)
		want   error
	}{
		{"task hash", testBundle(), func(doc map[string]any) {
			doc["task_hash"] = testTaskHash("rewritten task")
		}, ErrTamperedBundle},
		{"gate command", testBundle(), func(doc map[string]any) {
			gate := array(t, object(t, doc, "verification"), "gates")[0].(map[string]any)
			gate["command"] = []any{"true"}
		}, ErrTamperedBundle},
		{"gate exit code", testBundle(), func(doc map[string]any) {
			gate := array(t, object(t, doc, "verification"), "gates")[0].(map[string]any)
			gate["exit_code"] = json.Number("1")
		}, ErrTamperedBundle},
		{"gate status", testBundle(), func(doc map[string]any) {
			gate := array(t, object(t, doc, "verification"), "gates")[0].(map[string]any)
			gate["status"] = "skipped"
		}, ErrTamperedBundle},
		{"approval decision", testBundle(), func(doc map[string]any) {
			array(t, doc, "approvals")[0].(map[string]any)["decision"] = "reject"
		}, ErrTamperedBundle},
		{"approval actor", testBundle(), func(doc map[string]any) {
			actor := object(t, array(t, doc, "approvals")[0].(map[string]any), "actor")
			actor["id"] = "mallory"
		}, ErrTamperedBundle},
		{"merge commit", testBundle(), func(doc map[string]any) {
			object(t, doc, "merge")["merge_commit"] = testCommit(0xf)
		}, ErrTamperedBundle},
		{"deploy revision", testBundle(), func(doc map[string]any) {
			object(t, doc, "deploy")["revision"] = testCommit(0xf)
		}, ErrTamperedBundle},
		{"deploy observed health", testBundle(), func(doc map[string]any) {
			object(t, doc, "deploy")["observed_health"] = "unhealthy"
		}, ErrTamperedBundle},
		{"rollback restored revision", rolledBackBundle(), func(doc map[string]any) {
			object(t, doc, "rollback")["restored_revision"] = testCommit(0xf)
		}, ErrTamperedBundle},
		{"rollback status", rolledBackBundle(), func(doc map[string]any) {
			object(t, doc, "rollback")["status"] = "failed"
		}, ErrTamperedBundle},
		{"attachment digest", testBundle(), func(doc map[string]any) {
			array(t, doc, "attachments")[0].(map[string]any)["digest"] = testDigest("swapped bytes")
		}, ErrTamperedBundle},
		{"attachment path", testBundle(), func(doc map[string]any) {
			array(t, doc, "attachments")[0].(map[string]any)["path"] = "other.patch"
		}, ErrTamperedBundle},
		{"policy digest", testBundle(), func(doc map[string]any) {
			object(t, doc, "policy")["digest"] = testDigest("other policy")
		}, ErrTamperedBundle},
		{"non-claim", testBundle(), func(doc map[string]any) {
			claims := array(t, doc, "non_claims")
			claims[0] = "The bundle is a production qualification."
		}, ErrTamperedBundle},
		{"stage timestamp", testBundle(), func(doc map[string]any) {
			stage := array(t, doc, "stage_timestamps")[0].(map[string]any)
			stage["at"] = "2026-12-07T08:59:00Z"
		}, ErrTamperedBundle},
		{"ci conclusion", testBundle(), func(doc map[string]any) {
			ci := array(t, object(t, doc, "verification"), "ci")[0].(map[string]any)
			ci["conclusion"] = "failure"
		}, ErrTamperedBundle},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			document, _ := signTestBundle(t, tc.bundle)
			doc := documentMap(t, document)
			tc.mutate(doc)
			_, err := Verify(remarshal(t, doc), VerifyOptions{PublicKeys: []ed25519.PublicKey{pub}})
			if err == nil {
				t.Fatal("tampered bundle verified")
			}
			if !errors.Is(err, tc.want) {
				t.Fatalf("tampering surfaced as %v, want %v", err, tc.want)
			}
		})
	}
}

func TestVerificationRejectsTamperedSignatureBlock(t *testing.T) {
	pub := testPublicKey(0x01)
	document, signature := signTestBundle(t, testBundle())

	for name, mutate := range map[string]func(map[string]any){
		"key reference": func(doc map[string]any) { object(t, doc, "signature")["key_ref"] = "another-key" },
		"signed at":     func(doc map[string]any) { object(t, doc, "signature")["signed_at"] = "2026-12-07T09:19:00Z" },
		"signature value": func(doc map[string]any) {
			other := ed25519.Sign(testPrivateKey(0x09), []byte("different payload"))
			object(t, doc, "signature")["value"] = base64.StdEncoding.EncodeToString(other)
		},
	} {
		t.Run(name, func(t *testing.T) {
			doc := documentMap(t, document)
			mutate(doc)
			_, err := Verify(remarshal(t, doc), VerifyOptions{PublicKeys: []ed25519.PublicKey{pub}})
			if !errors.Is(err, ErrInvalidSignature) {
				t.Fatalf("%s tamper surfaced as %v, want ErrInvalidSignature", name, err)
			}
		})
	}

	t.Run("algorithm", func(t *testing.T) {
		doc := documentMap(t, document)
		object(t, doc, "signature")["algorithm"] = "rsa-pss"
		if _, err := Verify(remarshal(t, doc), VerifyOptions{PublicKeys: []ed25519.PublicKey{pub}}); !errors.Is(err, ErrUnsupportedSignatureAlgorithm) {
			t.Fatalf("algorithm swap: %v", err)
		}
	})
	t.Run("bundle digest", func(t *testing.T) {
		doc := documentMap(t, document)
		object(t, doc, "signature")["bundle_digest"] = testDigest("other bundle")
		if _, err := Verify(remarshal(t, doc), VerifyOptions{PublicKeys: []ed25519.PublicKey{pub}}); !errors.Is(err, ErrTamperedBundle) {
			t.Fatalf("bundle digest swap: %v", err)
		}
	})
	t.Run("unknown key id", func(t *testing.T) {
		doc := documentMap(t, document)
		object(t, doc, "signature")["key_id"] = testDigest("unknown key")
		if _, err := Verify(remarshal(t, doc), VerifyOptions{PublicKeys: []ed25519.PublicKey{pub}}); !errors.Is(err, ErrUnknownSigningKey) {
			t.Fatalf("key id swap: %v", err)
		}
	})
	if signature.Value == "" {
		t.Fatal("fixture has no signature value")
	}
}

func TestVerificationFailsClosedWithoutSignatureVersionOrKey(t *testing.T) {
	pub := testPublicKey(0x01)
	document, _ := signTestBundle(t, testBundle())

	doc := documentMap(t, document)
	delete(doc, "signature")
	if _, err := Verify(remarshal(t, doc), VerifyOptions{PublicKeys: []ed25519.PublicKey{pub}}); !errors.Is(err, ErrMissingSignature) {
		t.Fatalf("missing signature: %v", err)
	}

	doc = documentMap(t, document)
	delete(doc, "schema_version")
	if _, err := Verify(remarshal(t, doc), VerifyOptions{PublicKeys: []ed25519.PublicKey{pub}}); !errors.Is(err, ErrUnsupportedSchemaVersion) {
		t.Fatalf("missing schema version: %v", err)
	}

	doc = documentMap(t, document)
	doc["schema_version"] = "esf.change-evidence/v2"
	_, err := Verify(remarshal(t, doc), VerifyOptions{PublicKeys: []ed25519.PublicKey{pub}})
	if !errors.Is(err, ErrUnsupportedSchemaVersion) {
		t.Fatalf("unknown schema version: %v", err)
	}
	if !strings.Contains(err.Error(), SchemaVersion) {
		t.Fatalf("migration error does not name the supported version: %v", err)
	}

	if _, err := Verify(document, VerifyOptions{}); !errors.Is(err, ErrMissingPublicKey) {
		t.Fatalf("missing public key: %v", err)
	}
	if _, err := Verify(document, VerifyOptions{PublicKeys: []ed25519.PublicKey{testPublicKey(0x07)}}); !errors.Is(err, ErrUnknownSigningKey) {
		t.Fatalf("wrong public key: %v", err)
	}
}

func TestVerificationRejectsDuplicateKeysAndTrailingData(t *testing.T) {
	for name, document := range map[string]string{
		"duplicate field":  `{"schema_version":"esf.change-evidence/v1","schema_version":"esf.change-evidence/v1"}`,
		"trailing garbage": `{"schema_version":"esf.change-evidence/v1"} {}`,
		"malformed":        `{"schema_version":`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Verify([]byte(document), VerifyOptions{PublicKeys: []ed25519.PublicKey{testPublicKey(0x01)}}); err == nil {
				t.Fatal("ambiguous document verified")
			}
		})
	}
}

func TestRotatedKeyVerifiesNewAndRetainedOldBundles(t *testing.T) {
	oldPrivate, newPrivate := testPrivateKey(0x01), testPrivateKey(0x03)
	oldPublic, newPublic := oldPrivate.Public().(ed25519.PublicKey), newPrivate.Public().(ed25519.PublicKey)

	oldDocument, oldSignature := signTestBundle(t, testBundle())
	newDocument, newSignature, err := Sign(testBundle(), SignOptions{
		PrivateKeyPath: writeTestPrivateKey(t, newPrivate),
		KeyRef:         "factory-evidence-2027-01",
		SignedAt:       at(30),
	})
	if err != nil {
		t.Fatalf("sign with rotated key: %v", err)
	}
	if oldSignature.KeyID == newSignature.KeyID {
		t.Fatal("rotated key has the same id as the old key")
	}

	// The operator retains both public keys in one ring after rotation.
	ring := writeTestPublicKey(t, oldPublic, newPublic)
	for name, tc := range map[string]struct {
		document []byte
		keyID    string
	}{
		"old bundle": {oldDocument, oldSignature.KeyID},
		"new bundle": {newDocument, newSignature.KeyID},
	} {
		t.Run(name, func(t *testing.T) {
			result, err := VerifyFile(writeTempFile(t, tc.document), VerifyOptions{PublicKeyPath: ring})
			if err != nil {
				t.Fatalf("verify %s with the ring: %v", name, err)
			}
			if result.KeyID != tc.keyID {
				t.Fatalf("verified with %q, bundle was signed by %q", result.KeyID, tc.keyID)
			}
		})
	}

	// Retiring the old key makes only the old bundle unverifiable.
	newOnly := writeTestPublicKey(t, newPublic)
	if _, err := Verify(oldDocument, VerifyOptions{PublicKeyPath: newOnly}); !errors.Is(err, ErrUnknownSigningKey) {
		t.Fatalf("old bundle verified after the old key was retired: %v", err)
	}
	if _, err := Verify(newDocument, VerifyOptions{PublicKeyPath: newOnly}); err != nil {
		t.Fatalf("new bundle did not verify with the new key: %v", err)
	}
}

func TestVerificationRejectsCorrectlySignedButInvalidBundle(t *testing.T) {
	// A key holder must not be able to sign a bundle that misstates the
	// lifecycle: the verifier re-checks the contract after the signature.
	for _, tc := range []struct {
		name   string
		mutate func(*Bundle)
		want   string
	}{
		{"missing non-claims", func(b *Bundle) { b.NonClaims = nil }, "non-claims"},
		{"unexpected deployment", func(b *Bundle) { b.Change.FinalState = FinalStateMergedNoDeploy }, "MERGED_NO_DEPLOY must not carry"},
		{"failed deployment", func(b *Bundle) { b.Deploy.Status = DeploymentFailed }, "DEPLOYED requires a deployed"},
		{"failed rollback", func(b *Bundle) { *b = rolledBackBundle(); b.Rollback.Status = RollbackFailed }, "ROLLED_BACK requires a restored"},
		{"restored rollback", func(b *Bundle) { *b = rolledBackBundle(); b.Change.FinalState = FinalStateRollbackFailed }, "ROLLBACK_FAILED requires a failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := testBundle()
			tc.mutate(&b)
			b.Stages[len(b.Stages)-1].Stage = string(b.Change.FinalState)
			verifyInvalidSignedBundle(t, b, tc.want)
		})
	}
}

func verifyInvalidSignedBundle(t *testing.T, b Bundle, want string) {
	t.Helper()
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := Canonicalize(raw)
	if err != nil {
		t.Fatal(err)
	}
	document, _, err := sealDocument(canonical, testPrivateKey(0x01), "factory-evidence-2026-12", at(20))
	if err != nil {
		t.Fatalf("seal invalid bundle: %v", err)
	}
	if _, err := Verify(document, VerifyOptions{PublicKeys: []ed25519.PublicKey{testPublicKey(0x01)}}); !errors.Is(err, ErrInvalidBundle) || !strings.Contains(err.Error(), want) {
		t.Fatalf("signed invalid bundle verified: %v", err)
	}
}

func TestVerifyAttachmentsChecksRecordedContent(t *testing.T) {
	root := t.TempDir()
	patch := []byte("patch bytes")
	log := []byte("unit log")
	writeFile(t, filepath.Join(root, "changes.patch"), patch)
	writeFile(t, filepath.Join(root, "verification", "unit.log"), log)

	b := testBundle()
	b.Attachments = []Attachment{
		{Path: "changes.patch", Kind: AttachmentPatch, Digest: testDigest(string(patch)), Size: int64(len(patch))},
		{Path: "verification/unit.log", Kind: AttachmentGateLog, Digest: testDigest(string(log)), Size: int64(len(log))},
	}
	document, _ := signTestBundle(t, b)
	publicKey := writeTestPublicKey(t, testPublicKey(0x01))

	result, err := Verify(document, VerifyOptions{PublicKeys: []ed25519.PublicKey{testPublicKey(0x01)}, AttachmentRoot: root})
	if err != nil {
		t.Fatalf("verify with attachments: %v", err)
	}
	if result.AttachmentsVerified != 2 {
		t.Fatalf("verified %d attachments, want 2", result.AttachmentsVerified)
	}
	if _, err := VerifyFile(writeTempFile(t, document), VerifyOptions{PublicKeyPath: publicKey}); err != nil {
		t.Fatalf("verify without attachment root: %v", err)
	}

	writeFile(t, filepath.Join(root, "changes.patch"), []byte("tampered bytes"))
	if _, err := Verify(document, VerifyOptions{PublicKeys: []ed25519.PublicKey{testPublicKey(0x01)}, AttachmentRoot: root}); !errors.Is(err, ErrAttachmentMismatch) {
		t.Fatalf("modified attachment verified: %v", err)
	}

	if err := os.Remove(filepath.Join(root, "verification", "unit.log")); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(document, VerifyOptions{PublicKeys: []ed25519.PublicKey{testPublicKey(0x01)}, AttachmentRoot: root}); err == nil {
		t.Fatal("missing attachment verified")
	}
}

func TestPublicKeyFormatsAndKeyIDs(t *testing.T) {
	first, second := testPublicKey(0x01), testPublicKey(0x02)
	if KeyID(first) == KeyID(second) {
		t.Fatal("different keys share a key id")
	}
	if KeyID(first) != KeyID(first) || !strings.HasPrefix(KeyID(first), "sha256:") {
		t.Fatalf("key id is not stable: %q", KeyID(first))
	}

	pemBytes, err := EncodePublicKeyPEM(first)
	if err != nil {
		t.Fatalf("encode public key: %v", err)
	}
	parsed, err := ParsePublicKeys(pemBytes)
	if err != nil || len(parsed) != 1 || KeyID(parsed[0]) != KeyID(first) {
		t.Fatalf("PEM round trip: %v %v", parsed, err)
	}

	sshLine := openSSHEd25519Line(first)
	parsed, err = ParsePublicKeys([]byte(sshLine + "\n"))
	if err != nil || len(parsed) != 1 || KeyID(parsed[0]) != KeyID(first) {
		t.Fatalf("OpenSSH round trip: %v %v", parsed, err)
	}

	if _, err := ParsePublicKeys([]byte("not a key")); !errors.Is(err, ErrInvalidPublicKey) {
		t.Fatalf("garbage public key: %v", err)
	}
	if _, err := LoadPublicKeys(filepath.Join(t.TempDir(), "absent.pem")); !errors.Is(err, ErrInvalidPublicKey) {
		t.Fatalf("absent public key file: %v", err)
	}
}

func openSSHEd25519Line(pub ed25519.PublicKey) string {
	var wire bytes.Buffer
	for _, part := range [][]byte{[]byte("ssh-ed25519"), pub} {
		var length [4]byte
		binary.BigEndian.PutUint32(length[:], uint32(len(part)))
		wire.Write(length[:])
		wire.Write(part)
	}
	return "ssh-ed25519 " + base64.StdEncoding.EncodeToString(wire.Bytes()) + " operator@example"
}

func writeTempFile(t *testing.T, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "evidence.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func writeFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestVerificationRejectsUnknownSignatureFields(t *testing.T) {
	document, _ := signTestBundle(t, testBundle())
	doc := documentMap(t, document)
	object(t, doc, "signature")["nonce"] = "unexpected"
	if _, err := Verify(remarshal(t, doc), VerifyOptions{PublicKeys: []ed25519.PublicKey{testPublicKey(0x01)}}); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("unknown signature field: %v", err)
	}
}

func TestLoadPublicKeysFromStdin(t *testing.T) {
	publicKey := testPublicKey(0x01)
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	original := os.Stdin
	os.Stdin = reader
	defer func() {
		os.Stdin = original
		reader.Close()
	}()
	go func() {
		_, _ = writer.WriteString(openSSHEd25519Line(publicKey) + "\n")
		writer.Close()
	}()
	keys, err := LoadPublicKeys("-")
	if err != nil {
		t.Fatalf("load public key from stdin: %v", err)
	}
	if len(keys) != 1 || KeyID(keys[0]) != KeyID(publicKey) {
		t.Fatalf("stdin key ring: %v", keys)
	}
}
