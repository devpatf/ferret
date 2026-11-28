package audit

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/devpatf/ferret/internal/store"
)

// externalFromDB returns every checkpoint of an audit.db as a WORM copy would hold it, and the
// highest event seq.
func externalFromDB(t *testing.T, path string) ([]ExternalCheckpoint, int64) {
	t.Helper()
	db, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var ext []ExternalCheckpoint
	rows, err := db.Query(`SELECT seq,hash,payload,signature,key_id FROM checkpoints ORDER BY seq`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var x ExternalCheckpoint
		if err := rows.Scan(&x.Seq, &x.Hash, &x.Payload, &x.Signature, &x.KeyID); err != nil {
			t.Fatal(err)
		}
		x.Source = "s3://worm/"
		ext = append(ext, x)
	}
	rows.Close()
	var maxSeq int64
	db.QueryRow(`SELECT max(seq) FROM events`).Scan(&maxSeq)
	return ext, maxSeq
}

// TestPrefixDeletionDetected is the regression test for H3 (ported PoC): with plain write
// access to audit.db (no keys) an attacker inserts the retention_unlock marker and deletes the
// chain prefix up to an arbitrary checkpoint. Neither the offline verification (with seal key and
// WORM checkpoints) nor the server's verification may accept that.
func TestPrefixDeletionDetected(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	l := e.open()
	vks, _ := l.SealSetup()
	emitN(t, l, 20)
	e.clock.Add(time.Minute)
	if _, err := l.Checkpoint(ctx); err != nil {
		t.Fatal(err)
	}
	emitN(t, l, 20) // "incriminating" events
	e.clock.Add(time.Minute)
	cp2, err := l.Checkpoint(ctx)
	if err != nil {
		t.Fatal(err)
	}
	emitN(t, l, 5)
	if _, err := l.Checkpoint(ctx); err != nil {
		t.Fatal(err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	ext, maxSeq := externalFromDB(t, e.dbPath())

	db, err := store.Open(e.dbPath())
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{`INSERT INTO retention_unlock(id) VALUES(1)`, `DELETE FROM events WHERE seq <= ?`, `DELETE FROM retention_unlock`} {
		args := []any{}
		if q == `DELETE FROM events WHERE seq <= ?` {
			args = append(args, cp2.Seq)
		}
		if _, err := db.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()

	vk, _ := ParseVerificationKey(vks)
	rep, err := VerifyDB(ctx, e.dbPath(), VerifyOptions{SealKey: vk})
	if err != nil {
		t.Fatal(err)
	}
	if rep.OK || !hasFinding(rep, FindRetentionUnrecorded) {
		t.Fatalf("prefix deletion accepted offline: %v", errorCodes(rep))
	}
	rep, err = VerifyDB(ctx, e.dbPath(), VerifyOptions{SealKey: vk, External: ext, ExternalMaxSeq: maxSeq})
	if err != nil {
		t.Fatal(err)
	}
	if rep.OK || !hasFinding(rep, FindRetentionUnrecorded) || !hasFinding(rep, FindExternalMismatch) {
		t.Fatalf("prefix deletion accepted against the WORM checkpoints: %v", errorCodes(rep))
	}

	l2 := e.open()
	defer l2.Close()
	res, err := l2.Verify(ctx, true)
	if err != nil {
		t.Fatal(err)
	}
	if res.OK {
		t.Fatalf("server verification accepted the prefix deletion: %+v", res)
	}
	if st, _ := l2.Status(ctx); !st.Broken {
		t.Fatal("chain not marked broken")
	}
}

// TestRetentionMarkerLeftover: a retention_unlock row outside the retention transaction is
// reported (it permits deleting events).
func TestRetentionMarkerLeftover(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	l := e.open()
	emitN(t, l, 3)
	l.Close()
	db, err := store.Open(e.dbPath())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO retention_unlock(id) VALUES(1)`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	rep, err := VerifyDB(ctx, e.dbPath(), VerifyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !hasFinding(rep, FindRetentionUnrecorded) {
		t.Fatalf("marker not reported: %v", errorCodes(rep))
	}
}

// TestRetentionRecordChecked: legitimate retention verifies (also against WORM checkpoints of the
// pruned range); a retention record that does not match the anchor, or a too short retention, does
// not.
func TestRetentionRecordChecked(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	l := e.open()
	vks, _ := l.SealSetup()
	vk, _ := ParseVerificationKey(vks)
	for day := 0; day < 3; day++ {
		emitN(t, l, 5)
		e.clock.Add(24 * time.Hour)
	}
	e.clock.Add(400 * 24 * time.Hour)
	emitN(t, l, 2)
	e.settings.SetSetting(ctx, SettingAuditDays, 365)
	ext, _ := externalFromDB(t, e.dbPath())
	r, err := l.Prune(ctx)
	if err != nil || r == nil {
		t.Fatalf("prune: %+v %v", r, err)
	}
	emitN(t, l, 2)
	l.Close()
	rep, err := VerifyDB(ctx, e.dbPath(), VerifyOptions{SealKey: vk, External: ext})
	if err != nil || !rep.OK || rep.FirstSeq != r.ToSeq+1 {
		t.Fatalf("legitimate retention: %v %v", err, errorCodes(rep))
	}
	if rep, _ := VerifyDB(ctx, e.dbPath(), VerifyOptions{MinRetentionDays: 400}); !hasFinding(rep, FindRetentionUnrecorded) {
		t.Fatalf("retention below the required minimum: %v", errorCodes(rep))
	}
	// an attacker deletes further, up to a later checkpoint: the retention record no longer matches
	raw := openRaw(t, e.dbPath())
	var cp int64
	raw.db.QueryRow(`SELECT min(seq) FROM checkpoints WHERE seq > ?`, r.ToSeq+1).Scan(&cp)
	raw.exec(`DELETE FROM events WHERE seq <= ?`, cp)
	raw.db.Close()
	rep, _ = VerifyDB(ctx, e.dbPath(), VerifyOptions{SealKey: vk})
	if rep.OK || !hasFinding(rep, FindRetentionUnrecorded) {
		t.Fatalf("deletion beyond the retention record accepted: %v", errorCodes(rep))
	}
}

// TestSealKeyPlanPinned is the regression test for M5: a bare K_0 is refused, and an epoch
// schedule in audit.db (or a bundle) that differs from the verification key's is an error, so
// whoever stole K_e cannot shift the schedule to make resealed events look older.
func TestSealKeyPlanPinned(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	l := e.open()
	vks, _ := l.SealSetup()
	emitN(t, l, 3)
	l.Close()
	key, err := ParseVerificationKey(vks)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseVerificationKey(hexOf(key.K0)); err == nil {
		t.Fatal("bare K_0 accepted")
	}
	if _, err := VerifyDB(ctx, e.dbPath(), VerifyOptions{SealKey: &VerificationKey{K0: key.K0}}); err == nil {
		t.Fatal("seal key without schedule accepted")
	}
	if rep, _ := VerifyDB(ctx, e.dbPath(), VerifyOptions{SealKey: key}); !rep.OK {
		t.Fatalf("untampered: %v", errorCodes(rep))
	}
	// shift the recorded schedule (meta is not part of the chain)
	raw := openRaw(t, e.dbPath())
	raw.exec(`UPDATE meta SET value=? WHERE key='seal_start'`, fmt.Sprint(key.Start.Unix()-86400))
	raw.db.Close()
	rep, _ := VerifyDB(ctx, e.dbPath(), VerifyOptions{SealKey: key})
	if rep.OK || !hasFinding(rep, FindSealKeyMismatch) {
		t.Fatalf("shifted schedule accepted: %v", errorCodes(rep))
	}
	// meta and key agree, but the sealed setup event records the real schedule
	shifted := &VerificationKey{K0: key.K0, Start: key.Start.Add(-24 * time.Hour), Length: key.Length}
	rep, _ = VerifyDB(ctx, e.dbPath(), VerifyOptions{SealKey: shifted})
	if rep.OK || !hasFinding(rep, FindSealKeyMismatch) {
		t.Fatalf("schedule differing from the setup event accepted: %v", errorCodes(rep))
	}
}
