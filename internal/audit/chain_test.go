package audit

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/devpatf/ferret/internal/store"
)

func TestEmitChainVerify(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	l := e.open()
	vk, first := l.SealSetup()
	if !first || !strings.HasPrefix(vk, "fsk1:") {
		t.Fatalf("SealSetup = %q, %v", vk, first)
	}
	if vk2, again := l.SealSetup(); vk2 != "" || again {
		t.Fatal("verification key must be shown only once")
	}
	evs := emitN(t, l, 5)
	for i, ev := range evs {
		if ev.Seq != evs[0].Seq+int64(i) || ev.Hash == "" || ev.Seal == "" || ev.ID == "" || len(ev.Prev) != 64 {
			t.Fatalf("event %d: %+v", i, ev)
		}
		if i > 0 && ev.Prev != evs[i-1].Hash {
			t.Fatal("prev does not link")
		}
	}
	// genesis: seal.rotated(setup) + key.rotated(setup)
	g, err := l.Get(ctx, 1)
	if err != nil || g.Type != TSealRotated || g.Prev != GenesisPrev {
		t.Fatalf("genesis: %+v %v", g, err)
	}
	if k, _ := l.Get(ctx, 2); k.Type != TKeyRotated {
		t.Fatalf("second event: %s", k.Type)
	}
	if _, err := l.Get(ctx, 999); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get unknown: %v", err)
	}
	// caller supplied TS is preserved as data.occurred_at, chain time stays the writer's
	ev, err := l.Emit(ctx, Event{Type: TExec, TS: time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)})
	if err != nil || ev.Data["occurred_at"] != "2020-01-01T00:00:00Z" || !ev.TS.Equal(e.clock.Now()) {
		t.Fatalf("occurred_at: %+v %v", ev, err)
	}
	cp, err := l.Checkpoint(ctx)
	if err != nil || cp == nil || cp.Seq != ev.Seq {
		t.Fatalf("checkpoint: %+v %v", cp, err)
	}
	res, err := l.Verify(ctx, true)
	if err != nil || !res.OK {
		t.Fatalf("verify: %+v %v", res, err)
	}
	st, err := l.Status(ctx)
	if err != nil || st.Broken || st.LastCheckpoint == nil || st.SealFingerprint == "" || st.SigningKey == "" || st.OldestSeq != 1 {
		t.Fatalf("status: %+v %v", st, err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Emit(ctx, Event{Type: TExec}); !errors.Is(err, ErrClosed) {
		t.Fatalf("emit after close: %v", err)
	}
	key, _ := ParseVerificationKey(vk)
	rep, err := VerifyDB(ctx, e.dbPath(), VerifyOptions{SealKey: key})
	if err != nil || !rep.OK || rep.SealsVerified != rep.Events || rep.CheckpointsVerified == 0 {
		t.Fatalf("offline verify: %+v %v %v", rep, err, errorCodes(rep))
	}
	// reopen continues the chain; the verification key is not available again
	l = e.open()
	defer l.Close()
	if vk, first := l.SealSetup(); vk != "" || first {
		t.Fatal("SealSetup after restart must be empty")
	}
	emitN(t, l, 1)
	if res, _ := l.Verify(ctx, false); !res.OK {
		t.Fatalf("incremental verify: %+v", res)
	}
}

func TestEmitFailClosed(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	l := e.open()
	defer l.Close()
	emitN(t, l, 2)
	head := l.head
	cases := []Event{{}, {Type: TExec, Severity: "loud"}, {Type: TExec, Data: map[string]any{"x": strings.Repeat("a", maxEventBytes)}}}
	for _, ev := range cases {
		if _, err := l.Emit(ctx, ev); err == nil {
			t.Fatalf("expected error for %+v", ev.Type)
		}
	}
	// storage failure: nothing recorded, chain continues gap-free afterwards
	if _, err := l.db.Exec(`CREATE TRIGGER fail_insert BEFORE INSERT ON events BEGIN SELECT RAISE(ABORT, 'disk full'); END`); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Emit(ctx, Event{Type: TExec}); err == nil {
		t.Fatal("emit must fail when the insert fails")
	}
	if l.head != head {
		t.Fatal("head moved after failed emit")
	}
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := l.Emit(cctx, Event{Type: TExec}); err == nil {
		t.Fatal("emit with cancelled context must fail")
	}
	l.db.Exec(`DROP TRIGGER fail_insert`)
	ev, err := l.Emit(ctx, Event{Type: TExec})
	if err != nil || ev.Seq != head.Seq+1 || ev.Prev != head.Hash {
		t.Fatalf("after recovery: %+v %v", ev, err)
	}
	// seal key cannot be evolved (directory not writable) → emit fails, nothing recorded
	if os.Getuid() != 0 {
		os.Chmod(e.dir, 0o500)
		e.clock.Add(DefaultEpochLength)
		_, err := l.Emit(ctx, Event{Type: TExec})
		os.Chmod(e.dir, 0o700)
		if err == nil {
			t.Fatal("emit must fail if the seal key cannot be evolved")
		}
		if _, err := l.Emit(ctx, Event{Type: TExec}); err != nil {
			t.Fatal(err)
		}
	}
	if res, _ := l.Verify(ctx, true); !res.OK {
		t.Fatalf("verify: %+v", res)
	}
}

func TestTriggersAppendOnly(t *testing.T) {
	e := newEnv(t)
	l := e.open()
	defer l.Close()
	emitN(t, l, 1)
	l.Checkpoint(context.Background())
	for _, q := range []string{
		`UPDATE events SET type='x' WHERE seq=1`, `DELETE FROM events WHERE seq=1`,
		`DELETE FROM checkpoints`, `UPDATE checkpoints SET hash='x'`,
		`UPDATE signing_keys SET public='x'`, `DELETE FROM signing_keys`,
	} {
		if _, err := l.db.Exec(q); err == nil {
			t.Errorf("%s must be rejected", q)
		}
	}
}

func TestConcurrentEmit(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	e.tune.checkpointEvents = 50
	l := e.open()
	defer l.Close()
	var wg sync.WaitGroup
	const workers, per = 16, 25
	errs := make(chan error, workers*per)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < per; i++ {
				if _, err := l.Emit(ctx, Event{Type: TExec, Data: map[string]any{"i": i}}); err != nil {
					errs <- err
				}
				if i%10 == 0 {
					if _, err := l.Checkpoint(ctx); err != nil {
						errs <- err
					}
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	var n, mx int64
	l.db.QueryRow(`SELECT count(*), max(seq) FROM events`).Scan(&n, &mx)
	if n != mx {
		t.Fatalf("seq not gap-free: %d events, max %d", n, mx)
	}
	if res, _ := l.Verify(ctx, true); !res.OK {
		t.Fatalf("verify: %+v", res)
	}
}

func TestSealEvolutionAndDowntime(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	l := e.open()
	vk, _ := l.SealSetup()
	key, _ := ParseVerificationKey(vk)
	k0 := key.K0
	// key derivation is deterministic and one-way forward
	d := newSealDeriver(k0)
	k3, _ := d.key(3)
	k := append([]byte(nil), k0...)
	for i := 0; i < 3; i++ {
		k, _ = evolveKey(k)
	}
	if !bytes.Equal(k, k3) {
		t.Fatal("deriver differs from evolveKey")
	}
	// K_0 never touches the disk: the log starts in epoch 1 with K_1 (L8)
	if s, err := loadSeal(filepath.Join(e.dir, "seal.key")); err != nil || s.epoch != 1 || bytes.Equal(s.key, k0) {
		t.Fatalf("seal.key at setup: epoch %d err %v", s.epoch, err)
	}
	if strings.Contains(readFile(t, filepath.Join(e.dir, "seal.key")), hexOf(k0)) {
		t.Fatal("K_0 must never be written to seal.key")
	}
	if ev := emitN(t, l, 1)[0]; ev.Epoch != 1 {
		t.Fatalf("first epoch = %d", ev.Epoch)
	}
	e.clock.Add(2*DefaultEpochLength + time.Minute)
	ev := emitN(t, l, 1)[0]
	if ev.Epoch != 3 {
		t.Fatalf("epoch = %d", ev.Epoch)
	}
	rot, _, _ := l.Query(ctx, Filter{Types: []string{TSealRotated}, Limit: 1})
	if len(rot) == 0 || rot[0].Data["to_epoch"].(float64) != 3 || rot[0].Data["steps"].(float64) != 2 {
		t.Fatalf("seal.rotated: %+v", rot)
	}
	s, err := loadSeal(filepath.Join(e.dir, "seal.key"))
	if err != nil || s.epoch != 3 || !bytes.Equal(s.key, k3) {
		t.Fatalf("seal.key after rollover: epoch %d err %v", s.epoch, err)
	}
	if strings.Contains(readFile(t, filepath.Join(e.dir, "seal.key")), hexOf(k0)) {
		t.Fatal("K_0 must not remain in seal.key")
	}
	if st, _ := os.Stat(filepath.Join(e.dir, "seal.key")); st.Mode().Perm() != 0o600 {
		t.Fatalf("seal.key mode %v", st.Mode())
	}
	l.Close()
	// downtime of 10 epochs: catch up on open
	e.clock.Add(10 * DefaultEpochLength)
	l = e.open()
	rot, _, _ = l.Query(ctx, Filter{Types: []string{TSealRotated}, Limit: 1})
	if rot[0].Data["reason"] != "catch-up" || rot[0].Data["to_epoch"].(float64) != 13 {
		t.Fatalf("catch-up: %+v", rot[0].Data)
	}
	emitN(t, l, 2)
	l.Close()
	rep, err := VerifyDB(ctx, e.dbPath(), VerifyOptions{SealKey: key})
	if err != nil || !rep.OK || rep.SealsVerified != rep.Events {
		t.Fatalf("verify: %v %v", err, errorCodes(rep))
	}
	// wrong seal key is reported as such
	other := make([]byte, 32)
	rep, _ = VerifyDB(ctx, e.dbPath(), VerifyOptions{SealKey: &VerificationKey{K0: other, Start: key.Start, Length: key.Length}})
	if !hasFinding(rep, FindSealKeyMismatch) {
		t.Fatalf("wrong key: %v", errorCodes(rep))
	}
	// a foreign seal.key is refused
	os.WriteFile(filepath.Join(e.dir, "seal.key"), []byte(`{"format":"ferret-seal-key/v1","epoch":1,"key":"`+hexOf(other)+`","start":0,"epoch_seconds":900,"fingerprint":"00"}`), 0o600)
	if _, err := open(ctx, Options{Path: e.dbPath(), SealKeyPath: filepath.Join(e.dir, "seal.key"), Box: e.box, Settings: e.settings, Now: e.clock.Now}, e.tune); err == nil {
		t.Fatal("foreign seal key must be refused")
	}
}

func readFile(t *testing.T, p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func hexOf(b []byte) string {
	const h = "0123456789abcdef"
	out := make([]byte, 0, 2*len(b))
	for _, c := range b {
		out = append(out, h[c>>4], h[c&15])
	}
	return string(out)
}

func TestSigningKeyRotation(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	l := e.open()
	emitN(t, l, 3)
	_, oldID := l.SigningPublicKey()
	if err := l.RotateSigningKey(ctx); err != nil {
		t.Fatal(err)
	}
	_, newID := l.SigningPublicKey()
	if oldID == newID {
		t.Fatal("key not rotated")
	}
	emitN(t, l, 2)
	l.Checkpoint(ctx)
	l.Close()
	rep, err := VerifyDB(ctx, e.dbPath(), VerifyOptions{})
	if err != nil || !rep.OK || len(rep.Keys) != 2 || !rep.Keys[1].Endorsed {
		t.Fatalf("verify: %+v %v", rep, errorCodes(rep))
	}
	// pinning the first key trusts the endorsed successor
	rep, _ = VerifyDB(ctx, e.dbPath(), VerifyOptions{TrustedKeys: []string{rep.Keys[0].Public}})
	if !rep.OK {
		t.Fatalf("pinned: %v", errorCodes(rep))
	}
	rep, _ = VerifyDB(ctx, e.dbPath(), VerifyOptions{TrustedKeys: []string{base64.StdEncoding.EncodeToString(make([]byte, 32))}})
	if !hasFinding(rep, FindKeyUntrusted) {
		t.Fatalf("untrusted: %v", errorCodes(rep))
	}
	// reopening loads the rotated key from the settings
	l = e.open()
	defer l.Close()
	if _, id := l.SigningPublicKey(); id != newID {
		t.Fatal("rotated key not persisted")
	}
}

// ---------- tamper tests (spec §18) ----------

// tamperFixture builds a closed audit log with events in two seal epochs and checkpoints.
func tamperFixture(t *testing.T) (*env, *VerificationKey) {
	e := newEnv(t)
	l := e.open()
	vk, _ := l.SealSetup()
	emitN(t, l, 10)
	l.Checkpoint(context.Background())
	e.clock.Add(31 * time.Minute) // two epochs later
	emitN(t, l, 10)
	l.Checkpoint(context.Background())
	emitN(t, l, 3)
	l.Checkpoint(context.Background())
	l.Close()
	k, err := ParseVerificationKey(vk)
	if err != nil {
		t.Fatal(err)
	}
	return e, k
}

type rawDB struct {
	t  *testing.T
	db *sql.DB
}

func openRaw(t *testing.T, path string) *rawDB {
	db, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	for _, tr := range []string{"events_no_update", "events_no_delete", "checkpoints_no_delete", "checkpoints_update_tsa_only", "signing_keys_no_update", "signing_keys_no_delete"} {
		if _, err := db.Exec(`DROP TRIGGER ` + tr); err != nil { // root can do this
			t.Fatal(err)
		}
	}
	return &rawDB{t, db}
}

func (r *rawDB) exec(q string, args ...any) {
	if _, err := r.db.Exec(q, args...); err != nil {
		r.t.Fatalf("%s: %v", q, err)
	}
}

func (r *rawDB) maxSeq() int64 {
	var n int64
	r.db.QueryRow(`SELECT max(seq) FROM events`).Scan(&n)
	return n
}

func (r *rawDB) event(seq int64) Event {
	var body string
	if err := r.db.QueryRow(`SELECT body FROM events WHERE seq=?`, seq).Scan(&body); err != nil {
		r.t.Fatal(err)
	}
	var e Event
	json.Unmarshal([]byte(body), &e)
	return e
}

func (r *rawDB) put(e Event) {
	body, err := canonical(&e)
	if err != nil {
		r.t.Fatal(err)
	}
	r.exec(`UPDATE events SET body=?, hash=?, epoch=? WHERE seq=?`, string(body), e.Hash, e.Epoch, e.Seq)
}

// rehashFrom recomputes hashes (and seals with sealKey) from seq on, like an attacker holding the
// current seal key. If signer is set, checkpoints are re-signed too.
func (r *rawDB) rehashFrom(seq int64, sealKey []byte, epoch *int64, s *signer) {
	prev := r.event(seq - 1).Hash
	for i := seq; i <= r.maxSeq(); i++ {
		e := r.event(i)
		e.Prev = prev
		if epoch != nil {
			e.Epoch = *epoch
		}
		e.Hash, e.Seal = "", ""
		canon, _ := eventCanonical(&e)
		e.Hash, _ = chainHash(e.Prev, canon)
		e.Seal, _ = sealOf(sealKey, e.Hash)
		r.put(e)
		prev = e.Hash
		if s != nil {
			var n int
			r.db.QueryRow(`SELECT count(*) FROM checkpoints WHERE seq=?`, i).Scan(&n)
			if n > 0 {
				var p checkpointPayload
				var payload string
				r.db.QueryRow(`SELECT payload FROM checkpoints WHERE seq=?`, i).Scan(&payload)
				json.Unmarshal([]byte(payload), &p)
				p.Hash, p.Epoch = e.Hash, e.Epoch
				pb, _ := canonical(p)
				sig := base64.StdEncoding.EncodeToString(ed25519.Sign(s.priv, pb))
				r.exec(`UPDATE checkpoints SET hash=?, epoch=?, payload=?, signature=? WHERE seq=?`, e.Hash, e.Epoch, string(pb), sig, i)
			}
		}
	}
}

func (e *env) stolenKeys(t *testing.T) ([]byte, int64, *signer) {
	s, err := loadSeal(filepath.Join(e.dir, "seal.key"))
	if err != nil {
		t.Fatal(err)
	}
	var st signingKeySetting
	e.settings.GetSetting(context.Background(), SettingSigningKey, &st)
	seed, err := e.box.Open(purposeSigning, st.PrivateEnc)
	if err != nil {
		t.Fatal(err)
	}
	return s.key, s.epoch, newSigner(seed)
}

func TestTamperDetection(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name   string
		tamper func(t *testing.T, e *env, r *rawDB) VerifyOptions
		want   string
		seq    int64 // expected seq of the finding (0 = any)
	}{
		{"modify event", func(t *testing.T, e *env, r *rawDB) VerifyOptions {
			r.exec(`UPDATE events SET body=replace(body, '"via":"jump"', '"via":"direct"') WHERE seq=5`)
			return VerifyOptions{}
		}, FindHashMismatch, 5},
		{"delete event", func(t *testing.T, e *env, r *rawDB) VerifyOptions {
			r.exec(`DELETE FROM events WHERE seq=6`)
			return VerifyOptions{}
		}, FindSeqGap, 7},
		{"reorder events", func(t *testing.T, e *env, r *rawDB) VerifyOptions {
			a, b := r.event(5), r.event(6)
			ab, _ := canonical(&a)
			bb, _ := canonical(&b)
			r.exec(`UPDATE events SET body=? WHERE seq=5`, string(bb))
			r.exec(`UPDATE events SET body=? WHERE seq=6`, string(ab))
			return VerifyOptions{}
		}, FindSeqMismatch, 5},
		{"insert event (naive)", func(t *testing.T, e *env, r *rawDB) VerifyOptions {
			mx := r.maxSeq()
			ev := r.event(mx)
			ev.Seq, ev.Prev = mx+1, strings.Repeat("ab", 32)
			canon, _ := eventCanonical(&Event{Seq: ev.Seq, Type: TExec, Prev: ev.Prev})
			ev.Hash, _ = chainHash(ev.Prev, canon)
			body, _ := canonical(&ev)
			r.exec(`INSERT INTO events(seq,id,ts,day,type,severity,epoch,hash,body) VALUES(?,?,?,?,?,?,?,?,?)`,
				ev.Seq, "forged", ev.TS.Format(timeFormat), dayOf(ev.TS), ev.Type, ev.Severity, ev.Epoch, ev.Hash, string(body))
			return VerifyOptions{}
		}, FindHashMismatch, 0},
		{"insert event, chain recomputed", func(t *testing.T, e *env, r *rawDB) VerifyOptions {
			key, _, _ := e.stolenKeys(t)
			// shift 6.. by one and insert a forged event at 6
			mx := r.maxSeq()
			for s := mx; s >= 6; s-- {
				ev := r.event(s)
				ev.Seq = s + 1
				body, _ := canonical(&ev)
				r.exec(`INSERT INTO events(seq,id,ts,day,type,severity,epoch,hash,body) VALUES(?,?,?,?,?,?,?,?,?)`,
					s+1, ev.ID+"x", ev.TS.Format(timeFormat), dayOf(ev.TS), ev.Type, ev.Severity, ev.Epoch, ev.Hash, string(body))
				r.exec(`DELETE FROM events WHERE seq=?`, s)
			}
			f := r.event(5)
			f.Seq, f.Type, f.Data = 6, TAuthSuccess, map[string]any{"forged": true}
			body, _ := canonical(&f)
			r.exec(`INSERT INTO events(seq,id,ts,day,type,severity,epoch,hash,body) VALUES(?,?,?,?,?,?,?,?,?)`,
				6, "forged", f.TS.Format(timeFormat), dayOf(f.TS), f.Type, f.Severity, f.Epoch, "", string(body))
			r.rehashFrom(6, key, nil, nil)
			return VerifyOptions{}
		}, FindCheckpointMismatch, 0},
		{"rewrite with stolen keys (seal forged with later key)", func(t *testing.T, e *env, r *rawDB) VerifyOptions {
			key, _, s := e.stolenKeys(t)
			ev := r.event(5)
			ev.Data["via"] = "direct"
			r.put(ev)
			r.rehashFrom(5, key, nil, s) // checkpoints re-signed: only the seals tell
			return VerifyOptions{}
		}, FindSealInvalid, 5},
		{"rewrite with stolen keys, epoch bumped", func(t *testing.T, e *env, r *rawDB) VerifyOptions {
			key, ep, s := e.stolenKeys(t)
			ev := r.event(5)
			ev.Data["via"] = "direct"
			r.put(ev)
			r.rehashFrom(5, key, &ep, s)
			return VerifyOptions{}
		}, FindEpochAhead, 5},
		{"truncate tail (checkpoints too)", func(t *testing.T, e *env, r *rawDB) VerifyOptions {
			mx := r.maxSeq()
			var cs int64
			var hash, payload, sig, kid string
			r.db.QueryRow(`SELECT seq, hash, payload, signature, key_id FROM checkpoints ORDER BY seq DESC LIMIT 1`).Scan(&cs, &hash, &payload, &sig, &kid)
			r.exec(`DELETE FROM events WHERE seq > ?`, mx-8)
			r.exec(`DELETE FROM checkpoints WHERE seq > ?`, mx-8)
			// without an external copy the truncation is invisible ...
			rep, _ := VerifyDB(ctx, e.dbPath(), VerifyOptions{})
			if !rep.OK {
				t.Fatalf("truncation must not be detectable locally: %v", errorCodes(rep))
			}
			// ... with the WORM checkpoints it is detected
			return VerifyOptions{External: []ExternalCheckpoint{{Source: "s3://audit/ferret/", Seq: cs, Hash: hash, Payload: payload, Signature: sig, KeyID: kid}}}
		}, FindTruncated, 0},
		{"truncate tail (checkpoints left)", func(t *testing.T, e *env, r *rawDB) VerifyOptions {
			r.exec(`DELETE FROM events WHERE seq > ?`, r.maxSeq()-3)
			return VerifyOptions{}
		}, FindCheckpointBeyond, 0},
		{"alter checkpoint signature", func(t *testing.T, e *env, r *rawDB) VerifyOptions {
			var seq int64
			var sig string
			r.db.QueryRow(`SELECT seq, signature FROM checkpoints ORDER BY seq LIMIT 1`).Scan(&seq, &sig)
			b, _ := base64.StdEncoding.DecodeString(sig)
			b[0] ^= 1
			r.exec(`UPDATE checkpoints SET signature=? WHERE seq=?`, base64.StdEncoding.EncodeToString(b), seq)
			return VerifyOptions{}
		}, FindCheckpointSig, 0},
		{"delete checkpoint", func(t *testing.T, e *env, r *rawDB) VerifyOptions {
			r.exec(`DELETE FROM checkpoints WHERE seq = (SELECT min(seq) FROM checkpoints)`)
			return VerifyOptions{}
		}, FindCheckpointMissing, 0},
		{"replace signing key", func(t *testing.T, e *env, r *rawDB) VerifyOptions {
			s, _ := generateSigner()
			r.exec(`UPDATE signing_keys SET public=?`, base64.StdEncoding.EncodeToString(s.pub))
			return VerifyOptions{}
		}, FindKeyInvalid, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e, key := tamperFixture(t)
			if rep, _ := VerifyDB(ctx, e.dbPath(), VerifyOptions{SealKey: key}); !rep.OK {
				t.Fatalf("fixture must verify: %v", errorCodes(rep))
			}
			r := openRaw(t, e.dbPath())
			opts := tc.tamper(t, e, r)
			r.db.Close()
			opts.SealKey = key
			rep, err := VerifyDB(ctx, e.dbPath(), opts)
			if err != nil {
				t.Fatal(err)
			}
			if rep.OK || !hasFinding(rep, tc.want) {
				t.Fatalf("want %s, got %v", tc.want, errorCodes(rep))
			}
			if tc.seq != 0 {
				found := false
				for _, f := range rep.Findings {
					found = found || (f.Code == tc.want && f.Seq == tc.seq)
				}
				if !found {
					t.Fatalf("want %s at seq %d, got %v", tc.want, tc.seq, errorCodes(rep))
				}
			}
			t.Logf("detected: %s", rep.FirstError())
		})
	}
}

func TestServerVerifyMarksBroken(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	l := e.open()
	emitN(t, l, 5)
	l.Close()
	r := openRaw(t, e.dbPath())
	r.exec(`UPDATE events SET body=replace(body, '"via":"jump"', '"via":"x"') WHERE seq=4`)
	r.db.Close()
	l = e.open()
	defer l.Close()
	res, err := l.Verify(ctx, true)
	if err != nil || res.OK || res.BrokenAt != 4 || !strings.Contains(res.Error, FindHashMismatch) {
		t.Fatalf("verify: %+v %v", res, err)
	}
	st, _ := l.Status(ctx)
	if !st.Broken || len(e.alerts.list()) == 0 {
		t.Fatalf("broken flag / alert missing: %+v %v", st.Broken, e.alerts.list())
	}
	if ev, _, _ := l.Query(ctx, Filter{Types: []string{TAuditVerify}}); len(ev) != 1 || ev[0].Outcome != OutcomeFailure {
		t.Fatalf("verify event: %+v", ev)
	}
}
