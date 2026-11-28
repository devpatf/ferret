package secrets

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func TestSealOpen(t *testing.T) {
	k1, _ := hex.DecodeString(GenerateKey())
	k2, _ := hex.DecodeString(GenerateKey())
	b, err := New(k1)
	if err != nil {
		t.Fatal(err)
	}
	ct, err := b.Seal("target-secret:t1", []byte("hunter2"))
	if err != nil {
		t.Fatal(err)
	}
	pt, err := b.Open("target-secret:t1", ct)
	if err != nil || !bytes.Equal(pt, []byte("hunter2")) {
		t.Fatalf("roundtrip: %q %v", pt, err)
	}
	if _, err := b.Open("target-secret:t2", ct); err == nil {
		t.Fatal("purpose binding not enforced")
	}
	ct[len(ct)-1] ^= 1
	if _, err := b.Open("target-secret:t1", ct); err == nil {
		t.Fatal("tampering not detected")
	}
	ct[len(ct)-1] ^= 1
	// rotation: new primary, old key still opens
	b2, _ := New(k2, k1)
	if pt, err := b2.Open("target-secret:t1", ct); err != nil || string(pt) != "hunter2" {
		t.Fatalf("old key not usable: %v", err)
	}
	if !b2.NeedsRotation(ct) {
		t.Fatal("NeedsRotation false")
	}
	b3, _ := New(k2)
	if _, err := b3.Open("target-secret:t1", ct); err == nil {
		t.Fatal("unknown key opened ciphertext")
	}
}

func TestParseKey(t *testing.T) {
	h := GenerateKey()
	if k, err := ParseKey([]byte(h + "\n")); err != nil || len(k) != KeySize {
		t.Fatalf("hex: %v", err)
	}
	if _, err := ParseKey([]byte("short")); err == nil {
		t.Fatal("short key accepted")
	}
}
