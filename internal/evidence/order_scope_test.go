package evidence

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"
)

func orderSeal(t *testing.T, kind string, payload any) OrderSeal {
	t.Helper()
	seal, err := SealOrder(kind, payload, testPrivateKey(1))
	if err != nil {
		t.Fatal(err)
	}
	return seal
}

func TestOrderSealBindsCanonicalSubjectAndDomain(t *testing.T) {
	keys := []ed25519.PublicKey{testPublicKey(1)}
	seal := orderSeal(t, "scope", json.RawMessage(`{ "profile":"line", "fixture": 9007199254740993 }`))
	same := orderSeal(t, "scope", json.RawMessage(`{"fixture":9007199254740993,"profile":"line"}`))
	if seal.Digest != same.Digest || seal.Digest == orderSeal(t, "scope", json.RawMessage(`{"fixture":2,"profile":"line"}`)).Digest {
		t.Fatal("scope digest does not bind canonical fixture content")
	}
	var decoded struct {
		Fixture uint64
		Profile string
	}
	if err := VerifyOrderSeal(seal, "scope", keys, &decoded); err != nil || decoded.Fixture != 9007199254740993 {
		t.Fatalf("scope lost data: %+v, %v", decoded, err)
	}
	for _, kind := range []string{"candidate", "receipt"} {
		foreign := seal
		foreign.Kind = kind
		if VerifyOrderSeal(foreign, kind, keys, nil) == nil {
			t.Errorf("scope signature verified as %s", kind)
		}
	}
	// Give the legacy verifier an otherwise valid document signed by the
	// same key, with only the signature bytes taken from the scope domain.
	legacy, _ := signTestBundle(t, testBundle())
	doc := documentMap(t, legacy)
	object(t, doc, "signature")["value"] = base64.StdEncoding.EncodeToString(seal.Signature)
	if _, err := Verify(remarshal(t, doc), VerifyOptions{PublicKeys: keys}); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("legacy signature verification: %v", err)
	}
	for _, change := range []func(*OrderSeal){
		func(s *OrderSeal) { s.SignedAt = s.SignedAt.Add(1) },
		func(s *OrderSeal) { s.Payload = json.RawMessage(`{"profile":"line","fixture":9007199254740992}`) },
		func(s *OrderSeal) { s.Digest = testDigest("other") },
	} {
		altered := seal
		change(&altered)
		if VerifyOrderSeal(altered, "scope", keys, nil) == nil {
			t.Error("modified seal verified")
		}
	}
	if _, err := SealOrder("scope", json.RawMessage(`{"fixture":"one","fixture":"two"}`), testPrivateKey(1)); err == nil {
		t.Fatal("signed an ambiguous subject")
	}
}
