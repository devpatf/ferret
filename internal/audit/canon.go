package audit

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/gowebpki/jcs"
)

// Domain separation strings (docs/audit-format.md §2).
const (
	hashDomain = "ferret/audit/v1"
	sealDomain = "ferret/seal/v1"
)

// GenesisPrev is the prev value of the first event of a chain (64 hex zeros).
var GenesisPrev = strings.Repeat("0", 64)

// canonical returns the RFC 8785 (JCS) canonical form of v.
func canonical(v any) ([]byte, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return jcs.Transform(b)
}

// splitBody parses a stored event body and returns JCS(event without hash and seal) together with
// the hash and seal values found in the body.
func splitBody(body []byte) (canon []byte, hash, seal string, err error) {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(body, &m); err != nil {
		return nil, "", "", fmt.Errorf("invalid JSON: %w", err)
	}
	if raw, ok := m["hash"]; ok {
		if err := json.Unmarshal(raw, &hash); err != nil {
			return nil, "", "", errors.New("hash is not a string")
		}
	}
	if raw, ok := m["seal"]; ok {
		if err := json.Unmarshal(raw, &seal); err != nil {
			return nil, "", "", errors.New("seal is not a string")
		}
	}
	delete(m, "hash")
	delete(m, "seal")
	canon, err = canonical(m)
	return canon, hash, seal, err
}

// eventCanonical returns JCS(e without hash and seal).
func eventCanonical(e *Event) ([]byte, error) {
	c := *e
	c.Hash, c.Seal = "", ""
	b, err := json.Marshal(&c)
	if err != nil {
		return nil, err
	}
	canon, _, _, err := splitBody(b)
	return canon, err
}

// chainHash computes hex(SHA-256("ferret/audit/v1" ‖ prev ‖ canon)) where prev is the raw 32-byte
// previous hash.
func chainHash(prevHex string, canon []byte) (string, error) {
	prev, err := decodeHash(prevHex)
	if err != nil {
		return "", fmt.Errorf("prev: %w", err)
	}
	h := sha256.New()
	h.Write([]byte(hashDomain))
	h.Write(prev)
	h.Write(canon)
	return hex.EncodeToString(h.Sum(nil)), nil
}

// sealOf computes hex(HMAC-SHA-256(K_epoch, "ferret/seal/v1" ‖ hash)) with the raw 32-byte hash.
func sealOf(key []byte, hashHex string) (string, error) {
	raw, err := decodeHash(hashHex)
	if err != nil {
		return "", err
	}
	m := hmac.New(sha256.New, key)
	m.Write([]byte(sealDomain))
	m.Write(raw)
	return hex.EncodeToString(m.Sum(nil)), nil
}

func decodeHash(s string) ([]byte, error) {
	if len(s) != 64 {
		return nil, fmt.Errorf("hash must be 64 hex characters, got %d", len(s))
	}
	if strings.ToLower(s) != s {
		return nil, errors.New("hash must be lowercase hex")
	}
	return hex.DecodeString(s)
}

// hexEqual compares two hex strings in constant time.
func hexEqual(a, b string) bool {
	return len(a) == len(b) && hmac.Equal([]byte(a), []byte(b))
}
