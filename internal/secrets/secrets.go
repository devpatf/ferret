// Package secrets encrypts values at rest with the master key (XChaCha20-Poly1305 envelopes).
//
// Ciphertext layout: 0x01 | keyID (8 bytes) | nonce (24 bytes) | sealed data.
// keyID is the first 8 bytes of SHA-256("ferret/master-key-id" ‖ key), so several keys can be
// loaded during a rotation. Every value is bound to a purpose string (AAD) such as
// "target-secret:<id>" so ciphertexts cannot be swapped between rows or uses.
package secrets

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"

	"golang.org/x/crypto/chacha20poly1305"
)

const version = 0x01

// KeySize is the master key length in bytes.
const KeySize = 32

var ErrDecrypt = errors.New("secrets: cannot decrypt (wrong key or tampered data)")

type key struct {
	id  [8]byte
	raw []byte
}

// Box encrypts with the primary key and decrypts with any loaded key.
type Box struct {
	primary key
	all     []key
}

func keyID(raw []byte) [8]byte {
	h := sha256.New()
	h.Write([]byte("ferret/master-key-id"))
	h.Write(raw)
	var id [8]byte
	copy(id[:], h.Sum(nil))
	return id
}

// New creates a Box. primary is used for encryption, older keys only for decryption.
func New(primary []byte, older ...[]byte) (*Box, error) {
	if len(primary) != KeySize {
		return nil, fmt.Errorf("secrets: master key must be %d bytes, got %d", KeySize, len(primary))
	}
	b := &Box{primary: key{keyID(primary), bytes.Clone(primary)}}
	b.all = append(b.all, b.primary)
	for _, o := range older {
		if len(o) != KeySize {
			return nil, fmt.Errorf("secrets: old master key must be %d bytes", KeySize)
		}
		b.all = append(b.all, key{keyID(o), bytes.Clone(o)})
	}
	return b, nil
}

// PrimaryKeyID returns the hex id of the primary key (safe to log).
func (b *Box) PrimaryKeyID() string { return hex.EncodeToString(b.primary.id[:]) }

// Seal encrypts plaintext for purpose.
func (b *Box) Seal(purpose string, plaintext []byte) ([]byte, error) {
	aead, err := chacha20poly1305.NewX(b.primary.raw)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 1+8+chacha20poly1305.NonceSizeX, 1+8+chacha20poly1305.NonceSizeX+len(plaintext)+aead.Overhead())
	out[0] = version
	copy(out[1:9], b.primary.id[:])
	if _, err := rand.Read(out[9:]); err != nil {
		return nil, err
	}
	return aead.Seal(out, out[9:], plaintext, aad(purpose, out[:9])), nil
}

// Open decrypts a value produced by Seal for the same purpose.
func (b *Box) Open(purpose string, ct []byte) ([]byte, error) {
	if len(ct) < 1+8+chacha20poly1305.NonceSizeX+chacha20poly1305.Overhead || ct[0] != version {
		return nil, ErrDecrypt
	}
	for _, k := range b.all {
		if !bytes.Equal(k.id[:], ct[1:9]) {
			continue
		}
		aead, err := chacha20poly1305.NewX(k.raw)
		if err != nil {
			return nil, err
		}
		pt, err := aead.Open(nil, ct[9:9+chacha20poly1305.NonceSizeX], ct[9+chacha20poly1305.NonceSizeX:], aad(purpose, ct[:9]))
		if err != nil {
			return nil, ErrDecrypt
		}
		return pt, nil
	}
	return nil, ErrDecrypt
}

// NeedsRotation reports whether ct was sealed with a non-primary key.
func (b *Box) NeedsRotation(ct []byte) bool {
	return len(ct) >= 9 && !bytes.Equal(ct[1:9], b.primary.id[:])
}

func aad(purpose string, header []byte) []byte {
	return append([]byte("ferret/secrets/v1\x00"+purpose+"\x00"), header...)
}

// ParseKey decodes a master key given as 64 hex chars, base64 (std or url) or 32 raw bytes.
func ParseKey(data []byte) ([]byte, error) {
	s := strings.TrimSpace(string(data))
	if len(s) == 64 {
		if k, err := hex.DecodeString(s); err == nil {
			return k, nil
		}
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if k, err := enc.DecodeString(s); err == nil && len(k) == KeySize {
			return k, nil
		}
	}
	if len(data) == KeySize {
		return bytes.Clone(data), nil
	}
	return nil, errors.New("secrets: master key must be 32 bytes (hex, base64 or raw)")
}

// LoadKeyFile reads a master key file and refuses group/world-readable files.
func LoadKeyFile(path string) ([]byte, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if fi.Mode().Perm()&0o077 != 0 && !strings.HasPrefix(path, "/run/secrets/") {
		return nil, fmt.Errorf("secrets: %s is accessible by group/others (mode %o); chmod 600", path, fi.Mode().Perm())
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseKey(data)
}

// GenerateKey returns a new random master key, hex-encoded.
func GenerateKey() string {
	k := make([]byte, KeySize)
	if _, err := rand.Read(k); err != nil {
		panic(err)
	}
	return hex.EncodeToString(k)
}
