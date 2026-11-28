package audit

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/devpatf/ferret/internal/store"
)

// Signed statement types (docs/audit-format.md §5). The type field inside the signed JSON provides
// domain separation between checkpoints and key rotations.
const (
	keyIDDomain    = "ferret/audit/signing-key-id/v1"
	checkpointType = "ferret/checkpoint/v1"
	rotationType   = "ferret/key-rotation/v1"
)

type signer struct {
	keyID string
	pub   ed25519.PublicKey
	priv  ed25519.PrivateKey
}

// KeyID returns the id of an Ed25519 public key: hex of the first 8 bytes of
// SHA-256("ferret/audit/signing-key-id/v1" ‖ public key).
func KeyID(pub ed25519.PublicKey) string {
	h := sha256.New()
	h.Write([]byte(keyIDDomain))
	h.Write(pub)
	return hex.EncodeToString(h.Sum(nil)[:8])
}

func newSigner(seed []byte) *signer {
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	return &signer{keyID: KeyID(pub), pub: pub, priv: priv}
}

func generateSigner() (*signer, error) {
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return nil, err
	}
	defer wipe(seed)
	return newSigner(seed), nil
}

// signingKeySetting is the value of setting audit.signing_key.
type signingKeySetting struct {
	KeyID      string    `json:"key_id"`
	Public     string    `json:"public"`      // base64
	PrivateEnc []byte    `json:"private_enc"` // secrets.Box(purpose audit:signing, ed25519 seed)
	Created    time.Time `json:"created"`
}

type rotationStatement struct {
	Type      string `json:"type"`
	KeyID     string `json:"key_id"`
	Public    string `json:"public"`
	PrevKeyID string `json:"prev_key_id"`
	TS        string `json:"ts"`
}

func (l *Log) persistSigner(ctx context.Context, s *signer, now time.Time) error {
	enc, err := l.o.Box.Seal(purposeSigning, s.priv.Seed())
	if err != nil {
		return err
	}
	return l.o.Settings.SetSetting(ctx, SettingSigningKey, signingKeySetting{
		KeyID: s.keyID, Public: base64.StdEncoding.EncodeToString(s.pub), PrivateEnc: enc, Created: now,
	})
}

func (l *Log) initSigningKeyLocked(ctx context.Context, now time.Time) error {
	var st signingKeySetting
	err := l.o.Settings.GetSetting(ctx, SettingSigningKey, &st)
	if errors.Is(err, store.ErrNotFound) {
		s, err := generateSigner()
		if err != nil {
			return err
		}
		var known int
		if err := l.db.QueryRowContext(ctx, `SELECT count(*) FROM signing_keys`).Scan(&known); err != nil {
			return err
		}
		if err := l.persistSigner(ctx, s, now); err != nil {
			return fmt.Errorf("audit: store signing key: %w", err)
		}
		reason, sev := "setup", SevNotice
		if known > 0 {
			reason, sev = "replaced", SevCritical
			l.alert(ctx, SevCritical, "Audit signing key replaced",
				"The audit signing key was missing from the settings and has been replaced by a new, unendorsed key.")
		}
		if err := l.registerKeyLocked(ctx, now, s, nil, reason, sev); err != nil {
			return err
		}
		l.signer = s
		return nil
	}
	if err != nil {
		return fmt.Errorf("audit: read signing key: %w", err)
	}
	seed, err := l.o.Box.Open(purposeSigning, st.PrivateEnc)
	if err != nil {
		return fmt.Errorf("audit: decrypt signing key: %w", err)
	}
	if len(seed) != ed25519.SeedSize {
		return errors.New("audit: signing key has wrong size")
	}
	s := newSigner(seed)
	wipe(seed)
	if s.keyID != st.KeyID {
		return errors.New("audit: signing key id mismatch")
	}
	l.signer = s
	var n int
	if err := l.db.QueryRowContext(ctx, `SELECT count(*) FROM signing_keys WHERE key_id=?`, s.keyID).Scan(&n); err != nil {
		return err
	}
	if n == 0 { // e.g. a fresh audit.db next to an existing ferret.db
		return l.registerKeyLocked(ctx, now, s, nil, "registered", SevHigh)
	}
	return nil
}

// registerKeyLocked records a (new) public signing key in the chain (event key.rotated) and in the
// signing_keys table. If prev is set, the rotation statement is endorsed (signed) by prev.
func (l *Log) registerKeyLocked(ctx context.Context, now time.Time, s, prev *signer, reason, sev string) error {
	st := rotationStatement{Type: rotationType, KeyID: s.keyID, Public: base64.StdEncoding.EncodeToString(s.pub),
		TS: now.Truncate(time.Microsecond).Format(time.RFC3339Nano)}
	if prev != nil {
		st.PrevKeyID = prev.keyID
	}
	stmt, err := canonical(st)
	if err != nil {
		return err
	}
	var endorsement string
	if prev != nil {
		endorsement = base64.StdEncoding.EncodeToString(ed25519.Sign(prev.priv, stmt))
	}
	e := Event{
		Type: TKeyRotated, Severity: sev, Actor: actorFrom(ctx),
		Subject: &Subject{Kind: "key", ID: s.keyID, Name: "audit-signing"},
		Data: map[string]any{
			"reason": reason, "key_id": s.keyID, "public": st.Public, "prev_key_id": st.PrevKeyID,
			"statement": string(stmt), "endorsement": endorsement,
		},
	}
	_, err = l.appendLocked(ctx, e, now, func(tx *sql.Tx, ev *Event) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO signing_keys(key_id,public,created_at,prev_key_id,endorsement,statement,event_seq)
			VALUES(?,?,?,?,?,?,?)`, s.keyID, st.Public, now.Format(timeFormat), st.PrevKeyID, endorsement, string(stmt), ev.Seq)
		return err
	})
	return err
}

// RotateSigningKey replaces the audit signing key. The new public key is endorsed by the old one
// (event key.rotated). A checkpoint signed with the old key precedes the rotation and one signed
// with the new key follows it. The caller enforces dual control.
func (l *Log) RotateSigningKey(ctx context.Context) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return ErrClosed
	}
	now := l.now().UTC()
	if err := l.rolloverLocked(ctx, now); err != nil {
		return err
	}
	if _, err := l.checkpointLocked(ctx, now, "key-rotation", false); err != nil {
		return err
	}
	old := l.signer
	n, err := generateSigner()
	if err != nil {
		return err
	}
	if err := l.registerKeyLocked(ctx, now, n, old, "rotation", SevHigh); err != nil {
		return err
	}
	if err := l.persistSigner(ctx, n, now); err != nil {
		return fmt.Errorf("audit: store rotated signing key (old key stays active): %w", err)
	}
	l.signer = n
	wipe(old.priv)
	_, err = l.checkpointLocked(ctx, now, "key-rotation", false)
	return err
}

// SigningPublicKey returns the current public signing key (base64) and its id.
func (l *Log) SigningPublicKey() (pub, keyID string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.signer == nil {
		return "", ""
	}
	return base64.StdEncoding.EncodeToString(l.signer.pub), l.signer.keyID
}
