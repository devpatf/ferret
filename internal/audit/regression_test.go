package audit

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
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

// TestTSAPendingRecovered is the regression test for M6: a checkpoint left in tsa_state
// 'pending' (process stopped during the request) is requested again at the next start, and an
// S3 sink never waits forever for a token nobody requests.
func TestTSAPendingRecovered(t *testing.T) {
	ctx := context.Background()
	hang := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
	defer hang.Close()
	tsa := httptest.NewServer(newFakeTSA(t))
	defer tsa.Close()
	e := newEnv(t)
	e.clock = &fakeClock{t: time.Now().UTC()}
	e.settings.SetSetting(ctx, SettingTSAURL, hang.URL)
	l := e.open()
	emitN(t, l, 3)
	cp, err := l.Checkpoint(ctx)
	if err != nil || cp == nil {
		t.Fatal(err)
	}
	l.Close() // stops during the request
	state := func(l *Log) string {
		var s string
		l.db.QueryRow(`SELECT tsa_state FROM checkpoints WHERE seq=?`, cp.Seq).Scan(&s)
		return s
	}
	e.settings.SetSetting(ctx, SettingTSAURL, tsa.URL)
	l = e.open()
	waitFor(t, "recovered timestamp", func() bool { return state(l) == "done" })
	l.Close()

	// a pending state nobody requests (no TSA configured any more) is resolved at start
	raw := openRaw(t, e.dbPath())
	raw.exec(`UPDATE checkpoints SET tsa_state='pending' WHERE seq=(SELECT max(seq) FROM checkpoints)`)
	raw.db.Close()
	e.settings.SetSetting(ctx, SettingTSAURL, "")
	l = e.open()
	var pending int
	l.db.QueryRow(`SELECT count(*) FROM checkpoints WHERE tsa_state='pending'`).Scan(&pending)
	if pending != 0 {
		t.Fatalf("%d checkpoints still pending", pending)
	}
	l.Close()
}

// TestS3SinkStalePendingTSA: a pending state without a running request does not block the S3
// sink; a running request is surfaced as last_error.
func TestS3SinkStalePendingTSA(t *testing.T) {
	ctx := context.Background()
	s := newS3Env(t, newFakeS3())
	if err := s.l.ConfigureSinks(ctx, s.cfg); err != nil {
		t.Fatal(err)
	}
	emitN(t, s.l, 3)
	cp, _ := s.l.Checkpoint(ctx)
	if _, err := s.l.db.Exec(`UPDATE checkpoints SET tsa_state='pending' WHERE seq=?`, cp.Seq); err != nil {
		t.Fatal(err)
	}
	// while a request is registered the sink waits and says why
	s.l.tsaMu.Lock()
	s.l.tsaInFlight = map[int64]bool{cp.Seq: true}
	s.l.tsaMu.Unlock()
	runLog(t, s.l)
	waitFor(t, "waiting reason", func() bool {
		s.clock.Add(2 * time.Second)
		st, _ := s.l.Sinks(ctx)
		return strings.Contains(st[0].LastError, "RFC 3161")
	})
	s.l.tsaMu.Lock()
	delete(s.l.tsaInFlight, cp.Seq)
	s.l.tsaMu.Unlock()
	s.deliverAll(t)
	var st string
	s.l.db.QueryRow(`SELECT tsa_state FROM checkpoints WHERE seq=?`, cp.Seq).Scan(&st)
	if st != "failed" {
		t.Fatalf("tsa_state %s", st)
	}
}

// TestVerifyDetailsL8 covers the verification details of L8.
func TestVerifyDetailsL8(t *testing.T) {
	ctx := context.Background()
	t.Run("external checkpoints need a trusted key", func(t *testing.T) {
		e, key := tamperFixture(t)
		ext, _ := externalFromDB(t, e.dbPath())
		other, _ := generateSigner()
		rep, _ := VerifyDB(ctx, e.dbPath(), VerifyOptions{SealKey: key, External: ext,
			TrustedKeys: []string{base64.StdEncoding.EncodeToString(other.pub)}})
		if !findingWith(rep, FindKeyUntrusted, "external checkpoint") || rep.ExternalCheckpoints != 0 {
			t.Fatalf("untrusted external checkpoints: %v", errorCodes(rep))
		}
		unsigned := []ExternalCheckpoint{{Source: "s3://worm/", Seq: ext[0].Seq, Hash: ext[0].Hash}}
		if rep, _ := VerifyDB(ctx, e.dbPath(), VerifyOptions{SealKey: key, External: unsigned}); !findingWith(rep, FindExternalMismatch, "not signed") {
			t.Fatalf("unsigned external checkpoint: %v", errorCodes(rep))
		}
	})
	t.Run("ts never decreases", func(t *testing.T) {
		e, key := tamperFixture(t)
		r := openRaw(t, e.dbPath())
		sk, _, s := e.stolenKeys(t)
		ev := r.event(5)
		ev.TS = r.event(4).TS.Add(-time.Second)
		r.put(ev)
		r.rehashFrom(5, sk, nil, s)
		r.db.Close()
		rep, _ := VerifyDB(ctx, e.dbPath(), VerifyOptions{SealKey: key})
		if !hasFinding(rep, FindTSRegression) {
			t.Fatalf("ts regression: %v", errorCodes(rep))
		}
	})
	t.Run("bundles are compared within their range", func(t *testing.T) {
		e := newEnv(t)
		e.clock = &fakeClock{t: time.Now().UTC().Add(-2 * time.Hour)}
		l := e.open()
		vks, _ := l.SealSetup()
		key, _ := ParseVerificationKey(vks)
		emitN(t, l, 10)
		l.Checkpoint(ctx)
		mid := e.clock.Now()
		e.clock.Add(time.Minute)
		emitN(t, l, 10)
		l.Checkpoint(ctx)
		export := func(o ExportOptions) string {
			var buf bytes.Buffer
			if err := ExportDB(ctx, e.dbPath(), o, &buf); err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			if err := ExtractBundle(&buf, dir); err != nil {
				t.Fatal(err)
			}
			return dir
		}
		partial := export(ExportOptions{To: mid})
		full := export(ExportOptions{})
		// the chain continues after the export (checkpoints signed later than the bundle)
		e.clock.Add(3 * time.Hour)
		emitN(t, l, 5)
		l.Checkpoint(ctx)
		l.Close()
		ext, maxSeq := externalFromDB(t, e.dbPath())
		for name, dir := range map[string]string{"partial": partial, "full": full} {
			rep, m, err := VerifyBundleDir(ctx, dir, VerifyOptions{SealKey: key, External: ext, ExternalMaxSeq: maxSeq})
			if err != nil {
				t.Fatal(err)
			}
			if !rep.OK || hasFinding(rep, FindTruncated) || m.LastSeq >= maxSeq {
				t.Fatalf("%s bundle: false positive %v", name, errorCodes(rep))
			}
		}
		// a full bundle cut short after its creation is still detected
		p := filepath.Join(full, bundleEvents)
		b, _ := os.ReadFile(p)
		lines := bytes.SplitAfter(b, []byte("\n"))
		os.WriteFile(p, bytes.Join(lines[:len(lines)-6], nil), 0o600)
		rep, _, _ := VerifyBundleDir(ctx, full, VerifyOptions{SealKey: key, External: ext, ExternalMaxSeq: maxSeq})
		if !hasFinding(rep, FindTruncated) {
			t.Fatalf("truncated full bundle: %v", errorCodes(rep))
		}
	})
}
