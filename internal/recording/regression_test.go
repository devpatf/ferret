package recording

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/klauspost/compress/zstd"

	"github.com/devpatf/ferret/internal/audit"
	"github.com/devpatf/ferret/internal/core"
	"github.com/devpatf/ferret/internal/secrets"
	"github.com/devpatf/ferret/internal/store"
)

// forgeRecording replaces the cast track of a sealed recording with fake content and recomputes
// the manifest – no key is needed for that.
func forgeRecording(t *testing.T, w *writer) {
	t.Helper()
	fake := []byte(`{"version":2,"width":120,"height":40,"timestamp":0,"env":{"TERM":"xterm"},"title":"root@db01"}` + "\n" + `[0.000000,"o","ls\r\n"]` + "\n")
	var buf bytes.Buffer
	zw, _ := zstd.NewWriter(&buf)
	zw.Write(fake)
	zw.Close()
	must(t, os.WriteFile(filepath.Join(w.dir, "cast-000001.zst"), buf.Bytes(), 0o600))
	editManifest(t, w.dir, func(m *Manifest) {
		g := Genesis(TrackCast, m.ID)
		h := sha256.New()
		h.Write(g[:])
		h.Write(fake)
		var head [32]byte
		copy(head[:], h.Sum(nil))
		sum := sha256.Sum256(fake)
		m.Cast.Chunks = m.Cast.Chunks[:1]
		c := &m.Cast.Chunks[0]
		c.Size, c.StoredSize, c.SHA256, c.Head = int64(len(fake)), int64(buf.Len()), hex.EncodeToString(sum[:]), hexHash(head)
		m.Cast.Head, m.Cast.Bytes = hexHash(head), int64(len(fake))
	})
}

// TestRecordingReplaceDetected is the regression test for H4 (ported PoC): replacing the content
// of a recording and recomputing its (unauthenticated) manifest must not verify.
func TestRecordingReplaceDetected(t *testing.T) {
	f := newFixture(t)
	w := f.start(t, meta(core.RecordFull, false))
	must(t, w.Output([]byte("rm -rf /var/lib/evidence\r\n")))
	must(t, w.Close())
	sealed, ok := AnchorFromEvent(f.audit.Events[len(f.audit.Events)-1])
	if !ok || sealed.Type != audit.TRecSealed {
		t.Fatalf("no sealed event: %+v", f.audit.Events)
	}
	if res, _, err := VerifyAnchored(w.dir, []Anchor{sealed}); err != nil || !res.OK || res.SealedSeq != sealed.Seq {
		t.Fatalf("offline anchored verify: %+v %v", res, err)
	}
	forgeRecording(t, w)
	if res, _, err := VerifyAnchored(w.dir, []Anchor{sealed}); err != nil || res.OK || res.Status != StatusFailed {
		t.Fatalf("offline anchored verify of the forgery: %+v %v", res, err)
	}
	if m, err := ReadManifest(w.dir); err != nil || VerifyManifest(m, []Anchor{sealed}).OK {
		t.Fatalf("manifest-only verify of the forgery: %v", err)
	}
	if res, _, err := VerifyDir(w.dir); err != nil || !res.OK || res.SealedSeq != 0 {
		t.Fatalf("the forged chunk chain is consistent with the forged manifest (expected): %+v %v", res, err)
	}
	vr, err := f.s.Verify(context.Background(), w.ID())
	must(t, err)
	if vr.OK || vr.Status != StatusFailed || vr.SealedSeq != 0 {
		t.Fatalf("forged recording verified: %+v", vr)
	}
}

// TestRecordingUnsealedIsNotOK: a recording without a recording.sealed event is unverified even
// if its manifest claims a seal.
func TestRecordingUnsealedIsNotOK(t *testing.T) {
	f := newFixture(t)
	f.audit.Fail = os.ErrDeadlineExceeded // the seal event cannot be written
	w := f.start(t, meta(core.RecordFull, false))
	must(t, w.Output([]byte("id\r\n")))
	_ = w.Close()
	editManifest(t, w.dir, func(m *Manifest) { m.Sealed, m.SealedSeq = true, 42 })
	vr, err := f.s.Verify(context.Background(), w.ID())
	must(t, err)
	if vr.OK || vr.Status != StatusUnverified || vr.SealedSeq != 0 {
		t.Fatalf("unsealed recording: %+v", vr)
	}
	// without any audit lookup nothing is OK either
	s2, err := New(Options{Dir: f.dir, Audit: f.audit})
	must(t, err)
	defer s2.Close()
	vr, err = s2.Verify(context.Background(), w.ID())
	must(t, err)
	if vr.OK || vr.Status != StatusUnverified {
		t.Fatalf("no anchor source: %+v", vr)
	}
}

type memSettings struct {
	mu sync.Mutex
	m  map[string][]byte
}

func (s *memSettings) GetSetting(_ context.Context, key string, v any) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.m[key]
	if !ok {
		return store.ErrNotFound
	}
	return json.Unmarshal(b, v)
}

func (s *memSettings) SetSetting(_ context.Context, key string, v any) error {
	b, _ := json.Marshal(v)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[key] = b
	return nil
}

// TestVerifyWithAuditLog uses the real audit log as anchor source (passed as Options.Audit only).
func TestVerifyWithAuditLog(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	box, _ := secrets.New(make([]byte, 32))
	l, err := audit.Open(ctx, audit.Options{Path: filepath.Join(dir, "audit.db"), SealKeyPath: filepath.Join(dir, "seal.key"),
		Box: box, Settings: &memSettings{m: map[string][]byte{}}})
	must(t, err)
	defer l.Close()
	s, err := New(Options{Dir: filepath.Join(dir, "recordings"), Audit: l})
	must(t, err)
	defer s.Close()
	r, err := s.Start(ctx, meta(core.RecordFull, false))
	must(t, err)
	must(t, r.Output([]byte("uptime\r\n")))
	must(t, r.Close())
	w := r.(*writer)
	vr, err := s.Verify(ctx, w.ID())
	must(t, err)
	if !vr.OK || vr.Status != StatusSealed || vr.SealedSeq == 0 {
		t.Fatalf("verify: %+v", vr)
	}
	forgeRecording(t, w)
	vr, err = s.Verify(ctx, w.ID())
	must(t, err)
	if vr.OK || vr.Status != StatusFailed {
		t.Fatalf("forged: %+v", vr)
	}
}
