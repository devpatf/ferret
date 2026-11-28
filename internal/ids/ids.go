// Package ids generates identifiers and random secrets.
package ids

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/hex"
	"strings"

	"github.com/google/uuid"
)

// New returns a prefixed, time-ordered identifier such as "u_0193d2c47b1e7c2a9e553f0c2a1b9d10".
func New(prefix string) string {
	u := uuid.Must(uuid.NewV7())
	return prefix + "_" + strings.ReplaceAll(u.String(), "-", "")
}

// UUIDv7 returns a canonical UUIDv7 string (used for audit event ids).
func UUIDv7() string { return uuid.Must(uuid.NewV7()).String() }

// Prefixes used across Ferret.
const (
	User      = "u"
	Group     = "g"
	Target    = "t"
	Policy    = "p"
	Session   = "s"
	Recording = "rec"
	Request   = "req"
	Grant     = "gr"
	Ticket    = "tk"
	Token     = "tok"
	Key       = "k"
	MFA       = "mfa"
	Approval  = "ap"
)

// Secret returns n random bytes encoded as lowercase base32 without padding.
func Secret(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b))
}

// Bytes returns n random bytes.
func Bytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}

// HashSecret returns the hex SHA-256 of a high-entropy secret (tokens, tickets, session ids).
// Do not use for passwords.
func HashSecret(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// codeAlphabet avoids ambiguous characters (0/O, 1/I/L).
const codeAlphabet = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"

// Code returns a human-friendly code like "K7QM-2XRD" (groups of 4).
func Code(groups int) string {
	var sb strings.Builder
	limit := 256 - 256%len(codeAlphabet) // rejection sampling: no modulo bias
	buf := make([]byte, 1)
	for i := 0; i < groups*4; {
		if _, err := rand.Read(buf); err != nil {
			panic(err)
		}
		if int(buf[0]) >= limit {
			continue
		}
		if i > 0 && i%4 == 0 {
			sb.WriteByte('-')
		}
		sb.WriteByte(codeAlphabet[int(buf[0])%len(codeAlphabet)])
		i++
	}
	return sb.String()
}

// HexToken returns n random bytes hex-encoded.
func HexToken(n int) string { return hex.EncodeToString(Bytes(n)) }
