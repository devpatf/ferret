package audit

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/digitorus/timestamp"
)

func TestRetentionKeepsVerifiability(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	l := e.open()
	vk, _ := l.SealSetup()
	key, _ := ParseVerificationKey(vk)
	for day := 0; day < 3; day++ {
		emitN(t, l, 5)
		e.clock.Add(24 * time.Hour)
	}
	e.clock.Add(400 * 24 * time.Hour)
	emitN(t, l, 2) // seals the last old day with a segment checkpoint
	var cpsBefore int
	l.db.QueryRow(`SELECT count(*) FROM checkpoints`).Scan(&cpsBefore)
	e.settings.SetSetting(ctx, SettingAuditDays, 365)

	// an enabled sink that has not received the events blocks pruning
	if err := l.ConfigureSinks(ctx, []SinkConfig{{ID: "file1", Kind: SinkFile, Name: "file", Enabled: true,
		Options: map[string]any{"path": filepath.Join(e.dir, "sink.jsonl")}}}); err != nil {
		t.Fatal(err)
	}
	if r, err := l.Prune(ctx); err != nil || r != nil {
		t.Fatalf("prune with undelivered sink: %+v %v", r, err)
	}
	if err := l.ConfigureSinks(ctx, nil); err != nil {
		t.Fatal(err)
	}
	r, err := l.Prune(ctx)
	if err != nil || r == nil || r.FromSeq != 1 || len(r.Days) != 3 || r.Deleted != r.ToSeq {
		t.Fatalf("prune: %+v %v", r, err)
	}
	var cpsAfter int
	l.db.QueryRow(`SELECT count(*) FROM checkpoints`).Scan(&cpsAfter)
	if cpsAfter != cpsBefore {
		t.Fatalf("checkpoints must never be deleted: %d → %d", cpsBefore, cpsAfter)
	}
	if ev, _, _ := l.Query(ctx, Filter{Types: []string{TAuditPruned}}); len(ev) != 1 || ev[0].Data["to_seq"].(float64) != float64(r.ToSeq) {
		t.Fatalf("pruned event: %+v", ev)
	}
	if again, _ := l.Prune(ctx); again != nil {
		t.Fatalf("second prune: %+v", again)
	}
	if res, err := l.Verify(ctx, true); err != nil || !res.OK || res.From != r.ToSeq+1 {
		t.Fatalf("verify after prune: %+v %v", res, err)
	}
	emitN(t, l, 1)
	if res, _ := l.Verify(ctx, false); !res.OK {
		t.Fatalf("incremental after prune: %+v", res)
	}
	st, _ := l.Status(ctx)
	if st.OldestSeq != r.ToSeq+1 {
		t.Fatalf("oldest seq %d", st.OldestSeq)
	}
	l.Close()
	rep, err := VerifyDB(ctx, e.dbPath(), VerifyOptions{SealKey: key})
	if err != nil || !rep.OK || rep.FirstSeq != r.ToSeq+1 {
		t.Fatalf("offline after prune: %v %v", err, errorCodes(rep))
	}
	// removing the anchoring checkpoint makes the start unverifiable
	raw := openRaw(t, e.dbPath())
	raw.exec(`DELETE FROM checkpoints WHERE seq=?`, r.ToSeq)
	raw.db.Close()
	rep, _ = VerifyDB(ctx, e.dbPath(), VerifyOptions{})
	if !hasFinding(rep, FindStartUnanchored) {
		t.Fatalf("unanchored: %v", errorCodes(rep))
	}
}

func TestExportVerifyRoundTrip(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	l := e.open()
	vk, _ := l.SealSetup()
	key, _ := ParseVerificationKey(vk)
	emitN(t, l, 10)
	day1 := e.clock.Now().Add(24 * time.Hour)
	e.clock.Add(24 * time.Hour)
	emitN(t, l, 10)
	l.Checkpoint(ctx)
	emitN(t, l, 2)

	verifyBundle := func(o ExportOptions, offline bool) (*Report, *BundleManifest) {
		var buf bytes.Buffer
		var err error
		if offline {
			err = ExportDB(ctx, e.dbPath(), o, &buf)
		} else {
			err = l.Export(ContextWithActor(ctx, Actor{Kind: ActorUser, Name: "carol"}), o, &buf)
		}
		if err != nil {
			t.Fatal(err)
		}
		dir := t.TempDir()
		if err := ExtractBundle(bytes.NewReader(buf.Bytes()), dir); err != nil {
			t.Fatal(err)
		}
		rep, m, err := VerifyBundleDir(ctx, dir, VerifyOptions{SealKey: key})
		if err != nil {
			t.Fatal(err)
		}
		if !rep.OK {
			t.Fatalf("bundle verify: %v", errorCodes(rep))
		}
		return rep, m
	}
	rep, m := verifyBundle(ExportOptions{}, false)
	if m.FirstSeq != 1 || rep.Events != m.Events || rep.SealsVerified != rep.Events {
		t.Fatalf("full export: %+v %+v", m, rep)
	}
	ex, _, _ := l.Query(ctx, Filter{Types: []string{TAuditExported}})
	if len(ex) != 1 || ex[0].Actor.Name != "carol" {
		t.Fatalf("audit.exported: %+v", ex)
	}
	// a range export is widened to checkpoint boundaries and verifies on its own
	rep, m = verifyBundle(ExportOptions{From: day1}, true)
	if m.FirstSeq <= 1 || rep.FirstSeq != m.FirstSeq {
		t.Fatalf("range export: %+v", m)
	}
	// a tampered bundle fails
	var buf bytes.Buffer
	ExportDB(ctx, e.dbPath(), ExportOptions{}, &buf)
	dir := t.TempDir()
	ExtractBundle(&buf, dir)
	p := filepath.Join(dir, bundleEvents)
	b, _ := os.ReadFile(p)
	os.WriteFile(p, bytes.Replace(b, []byte(`"via":"jump"`), []byte(`"via":"evil"`), 1), 0o600)
	rep, _, _ = VerifyBundleDir(ctx, dir, VerifyOptions{SealKey: key})
	if rep.OK || !hasFinding(rep, FindHashMismatch) {
		t.Fatalf("tampered bundle: %v", errorCodes(rep))
	}
	l.Close()
}

func TestExtractBundleRejectsTraversal(t *testing.T) {
	for _, name := range []string{"../evil", "/abs", "a/../../b"} {
		var buf bytes.Buffer
		tw := tar.NewWriter(&buf)
		tarBytes(tw, name, []byte("x"))
		tw.Close()
		if err := ExtractBundle(&buf, t.TempDir()); err == nil {
			t.Errorf("%q accepted", name)
		}
	}
}

func TestQuery(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	l := e.open()
	defer l.Close()
	from := e.clock.Now()
	for i := 0; i < 30; i++ {
		ev := Event{Type: TExec, Actor: Actor{Kind: ActorUser, ID: "u_1", Name: "alice"}, Session: "s_1",
			Subject: &Subject{Kind: "target", ID: "t_1", Name: "db01"}, Outcome: OutcomeSuccess, Data: map[string]any{"cmd": "uptime"}}
		if i%3 == 0 {
			ev.Type, ev.Actor, ev.Severity, ev.Outcome = TAuthFailure, Actor{Kind: ActorUser, Name: "bob"}, SevWarning, OutcomeFailure
			ev.Data = map[string]any{"reason": "Bad Key"}
		}
		if _, err := l.Emit(ctx, ev); err != nil {
			t.Fatal(err)
		}
		e.clock.Add(time.Second)
	}
	cases := []struct {
		f    Filter
		want int
	}{
		{Filter{Types: []string{TAuthFailure}}, 10},
		{Filter{Types: []string{"auth.*"}}, 10},
		{Filter{Actor: "alice"}, 20},
		{Filter{Actor: "u_1", Target: "db01", Session: "s_1"}, 20},
		{Filter{Severity: SevWarning, Outcome: OutcomeFailure}, 10},
		{Filter{Q: "bad key"}, 10},
		{Filter{Q: "%"}, 0},
		{Filter{From: from.Add(10 * time.Second), To: from.Add(19 * time.Second), Types: []string{TExec, TAuthFailure}}, 10},
	}
	for _, c := range cases {
		var all []Event
		f := c.f
		f.Limit = 7
		for {
			evs, next, err := l.Query(ctx, f)
			if err != nil {
				t.Fatal(err)
			}
			all = append(all, evs...)
			if next == "" {
				break
			}
			f.Cursor = next
		}
		if len(all) != c.want {
			t.Errorf("%+v: got %d want %d", c.f, len(all), c.want)
		}
		for i := 1; i < len(all); i++ {
			if all[i].Seq >= all[i-1].Seq {
				t.Fatal("not newest first")
			}
		}
	}
	if _, _, err := l.Query(ctx, Filter{Cursor: "x"}); err == nil {
		t.Fatal("bad cursor accepted")
	}
	ch, cancel := l.Subscribe()
	emitN(t, l, 1)
	select {
	case ev := <-ch:
		if ev.Type != TSessionStarted {
			t.Fatalf("subscribe got %s", ev.Type)
		}
	case <-time.After(time.Second):
		t.Fatal("no event on subscription")
	}
	cancel()
	cancel()
	cps, _, err := l.Checkpoints(ctx, "", 10)
	if err != nil {
		t.Fatal(err)
	}
	_ = cps
}

// ---------- RFC 3161 ----------

type fakeTSA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newFakeTSA(t *testing.T) *fakeTSA {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "Example TSA"},
		NotBefore: time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(2040, 1, 1, 0, 0, 0, 0, time.UTC),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return &fakeTSA{cert: c, key: k}
}

func (f *fakeTSA) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	req, err := timestamp.ParseRequest(body)
	if err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	ts := timestamp.Timestamp{HashAlgorithm: req.HashAlgorithm, HashedMessage: req.HashedMessage, Time: time.Now().UTC(),
		Nonce: req.Nonce, Policy: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 32473, 1}, AddTSACertificate: true}
	resp, err := ts.CreateResponseWithOpts(f.cert, f.key, crypto.SHA256)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	w.Header().Set("Content-Type", "application/timestamp-reply")
	w.Write(resp)
}

func TestCheckpointTSA(t *testing.T) {
	ctx := context.Background()
	tsa := newFakeTSA(t)
	srv := httptest.NewServer(tsa)
	defer srv.Close()
	e := newEnv(t)
	e.clock = &fakeClock{t: time.Now().UTC()}
	e.settings.SetSetting(ctx, SettingTSAURL, srv.URL)
	l := e.open()
	emitN(t, l, 3)
	cp, err := l.Checkpoint(ctx)
	if err != nil || cp == nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		c, _ := l.lastCheckpoint(ctx)
		if c.TSA != nil {
			break
		}
		if time.Now().After(deadline) {
			var state string
			l.db.QueryRow(`SELECT tsa_state FROM checkpoints WHERE seq=?`, cp.Seq).Scan(&state)
			t.Fatalf("no TSA token (state %s)", state)
		}
		time.Sleep(20 * time.Millisecond)
	}
	l.Close()
	roots := x509.NewCertPool()
	roots.AddCert(tsa.cert)
	rep, err := VerifyDB(ctx, e.dbPath(), VerifyOptions{TSARoots: roots})
	if err != nil || !rep.OK || rep.TSAVerified != 1 {
		t.Fatalf("verify: %+v %v", rep, errorCodes(rep))
	}
	// a token for different data is rejected
	raw := openRaw(t, e.dbPath())
	raw.exec(`UPDATE checkpoints SET payload=replace(payload, '"type"', '"type" ') WHERE tsa_token IS NOT NULL`)
	raw.db.Close()
	rep, _ = VerifyDB(ctx, e.dbPath(), VerifyOptions{TSARoots: roots})
	if rep.OK {
		t.Fatal("altered checkpoint with TSA must fail")
	}
	// direct token checks: right root, wrong root, wrong payload
	payload := []byte(`{"type":"ferret/checkpoint/v1"}`)
	token, _, err := requestTimestamp(ctx, nil, srv.URL, payload)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyTimestampToken(token, payload, roots); err != nil {
		t.Fatal(err)
	}
	other := x509.NewCertPool()
	other.AddCert(newFakeTSA(t).cert)
	if _, err := VerifyTimestampToken(token, payload, other); err == nil {
		t.Fatal("token from an untrusted TSA accepted")
	}
	if _, err := VerifyTimestampToken(token, []byte("other"), nil); err == nil {
		t.Fatal("token for other data accepted")
	}
}
