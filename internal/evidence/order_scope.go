package evidence

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"time"
)

const orderSchema = "esf.order-evidence/v1"

// OrderSeal signs a single review subject. Digest is stable across retries
// and key rotation. The signature also binds the domain, signer and time.
type OrderSeal struct {
	SchemaVersion string          `json:"schema_version"`
	Kind          string          `json:"kind"`
	Payload       json.RawMessage `json:"payload"`
	Digest        string          `json:"digest"`
	KeyID         string          `json:"key_id"`
	SignedAt      time.Time       `json:"signed_at"`
	Signature     []byte          `json:"signature"`
}

// OrderScope contains the authorized criteria and the frozen specification,
// graph and policy in Details.
type OrderScope struct {
	OrderID       string              `json:"order_id"`
	Revision      uint64              `json:"revision"`
	Criteria      []OrderCondition    `json:"criteria"`
	Supersessions []OrderSupersession `json:"supersessions,omitempty"`
	Details       json.RawMessage     `json:"details"`
}

type OrderCondition struct {
	ID      string          `json:"id"`
	Manual  bool            `json:"manual"`
	Details json.RawMessage `json:"details,omitempty"`
}

type OrderSupersession struct {
	ID        string `json:"id"`
	Authority string `json:"authority"`
	Reason    string `json:"reason"`
}

func orderKind(kind string) bool {
	switch kind {
	case "scope", "candidate", "receipt":
		return true
	}
	// V2 subjects carry their own kinds, so their signed domain strings never
	// collide with a V1 scope, candidate or receipt.
	return orderV2Kind(kind)
}

func (s OrderSeal) message() []byte {
	return []byte(orderSchema + "/" + s.Kind + "/ed25519\n" + s.Digest + "\n" + s.KeyID + "\n" + s.SignedAt.UTC().Format(time.RFC3339Nano))
}

// SealOrder signs the exact canonical payload. The caller selects the
// material permitted in the protected export before signing.
func SealOrder(kind string, value any, key ed25519.PrivateKey) (OrderSeal, error) {
	if !orderKind(kind) {
		return OrderSeal{}, fmt.Errorf("%w: unknown order subject", ErrInvalidBundle)
	}
	if len(key) != ed25519.PrivateKeySize {
		return OrderSeal{}, ErrInvalidSigningKey
	}
	raw, err := json.Marshal(value)
	if err != nil {
		return OrderSeal{}, err
	}
	payload, err := Canonicalize(raw)
	if err != nil {
		return OrderSeal{}, err
	}
	seal := OrderSeal{
		SchemaVersion: orderSchema, Kind: kind, Payload: payload,
		Digest: digestOfBytes(payload), KeyID: KeyID(key.Public().(ed25519.PublicKey)), SignedAt: time.Now().UTC(),
	}
	seal.Signature = ed25519.Sign(key, seal.message())
	return seal, nil
}

// VerifyOrderSeal authenticates one subject under an externally selected
// domain and keyring before decoding it. Pass nil for a signature check only.
func VerifyOrderSeal(seal OrderSeal, kind string, keys []ed25519.PublicKey, out any) error {
	if seal.SchemaVersion != orderSchema {
		return ErrUnsupportedSchemaVersion
	}
	if !orderKind(kind) || kind != seal.Kind || seal.SignedAt.IsZero() {
		return ErrInvalidSignature
	}
	trusted, err := verificationKeys(VerifyOptions{PublicKeys: keys})
	if err != nil {
		return err
	}
	key := selectPublicKey(trusted, seal.KeyID)
	if key == nil {
		return ErrUnknownSigningKey
	}
	payload, err := Canonicalize(seal.Payload)
	if err != nil || digestOfBytes(payload) != seal.Digest {
		return ErrTamperedBundle
	}
	if !ed25519.Verify(key, seal.message(), seal.Signature) {
		return ErrInvalidSignature
	}
	if out != nil {
		decoder := json.NewDecoder(bytes.NewReader(payload))
		decoder.DisallowUnknownFields()
		decoder.UseNumber()
		if err := decoder.Decode(out); err != nil {
			return fmt.Errorf("%w: malformed order %s: %v", ErrInvalidBundle, kind, err)
		}
	}
	return nil
}
