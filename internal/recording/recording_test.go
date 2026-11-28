package recording

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"

	"github.com/devpatf/ferret/internal/audit"
	"github.com/devpatf/ferret/internal/core"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// anchorLog wraps audit.Memory and, like *audit.Log, serves RecordingAnchors.
type anchorLog struct {
	mu  sync.Mutex
	mem *audit.Memory
}

func (a *anchorLog) Emit(ctx context.Context, e audit.Event) (audit.Event, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.mem.Emit(ctx, e)
}

func (a *anchorLog) RecordingAnchors(_ context.Context, id string) ([]audit.Event, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []audit.Event
	for _, e := range a.mem.Events {
		if (e.Type == audit.TRecCheckpoint || e.Type == audit.TRecSealed) && e.Subject != nil && e.Subject.ID == id {
			out = append(out, e)
		}
	}
	return out, nil
}

type fixture struct {
	s     *Store
	clk   *clock
	audit *audit.Memory
	dir   string
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	clk := &clock{t: time.Date(2026, 11, 28, 9, 14, 3, 0, time.UTC)}
	mem := &audit.Memory{}
	dir := t.TempDir()
	s, err := New(Options{Dir: dir, Audit: &anchorLog{mem: mem}, Now: clk.Now})
	if err != nil {
		t.Fatal(err)
	}
	s.tick = time.Hour // tests drive tick() explicitly
	t.Cleanup(func() { s.Close() })
	return &fixture{s: s, clk: clk, audit: mem, dir: dir}
}

func meta(mode string, input bool) core.SessionMeta {
	return core.SessionMeta{
		SessionID: "s_0193d2c47b1e7c2a9e553f0c2a1b9d10", UserName: "alice", TargetName: "db01", Login: "root",
		Spec: core.RecordingSpec{Mode: mode, CaptureInput: input}, Cols: 120, Rows: 40, Term: "xterm-256color",
	}
}

func (f *fixture) start(t *testing.T, m core.SessionMeta) *writer {
	t.Helper()
	if m.StartedAt.IsZero() {
		m.StartedAt = f.clk.Now()
	}
	r, err := f.s.Start(context.Background(), m)
	if err != nil {
		t.Fatal(err)
	}
	return r.(*writer)
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func readAll(t *testing.T, rc io.ReadCloser, err error) string {
	t.Helper()
	must(t, err)
	defer rc.Close()
	b, err := io.ReadAll(rc)
	must(t, err)
	return string(b)
}

// castOutput parses an asciicast stream and returns the header and concatenated data per code.
func castOutput(t *testing.T, s string) (map[string]any, map[string]string) {
	t.Helper()
	sc := bufio.NewScanner(strings.NewReader(s))
	sc.Buffer(nil, 1<<20)
	if !sc.Scan() {
		t.Fatal("empty cast")
	}
	var hdr map[string]any
	must(t, json.Unmarshal(sc.Bytes(), &hdr))
	out := map[string]string{}
	last := -1.0
	for sc.Scan() {
		var rec []any
		if err := json.Unmarshal(sc.Bytes(), &rec); err != nil {
			t.Fatalf("bad record %q: %v", sc.Text(), err)
		}
		ts := rec[0].(float64)
		if ts < last {
			t.Fatalf("time went backwards: %v < %v", ts, last)
		}
		last = ts
		out[rec[1].(string)] += rec[2].(string)
	}
	return hdr, out
}

func TestRoundTrip(t *testing.T) {
	f := newFixture(t)
	w := f.start(t, meta(core.RecordFull, false))
	must(t, w.Output([]byte("hello\r\n")))
	f.clk.Advance(1500 * time.Millisecond)
	must(t, w.Resize(100, 30))
	ae := []byte("äé€\n")
	for _, b := range ae { // split multibyte characters across writes
		must(t, w.Output([]byte{b}))
	}
	must(t, w.Event("channel.opened", map[string]any{"type": "session"}))
	must(t, w.Event("sftp.op", map[string]any{"op": "open", "path": "/etc/hosts"}))
	f.clk.Advance(2 * time.Second)
	must(t, w.Close())
	must(t, w.Close()) // idempotent

	hdr, out := castOutput(t, readCast(t, f, w.ID()))
	if hdr["version"].(float64) != 2 || hdr["width"].(float64) != 120 || hdr["height"].(float64) != 40 {
		t.Fatalf("header %v", hdr)
	}
	if hdr["env"].(map[string]any)["TERM"] != "xterm-256color" || hdr["title"] != "root@db01" {
		t.Fatalf("header %v", hdr)
	}
	if out["o"] != "hello\r\näé€\n" || out["r"] != "100x30" || out["i"] != "" {
		t.Fatalf("records %q", out)
	}
	ev := readEvents(t, f, w.ID())
	lines := strings.Split(strings.TrimSpace(ev), "\n")
	if len(lines) != 2 || !strings.Contains(lines[1], `"kind":"sftp.op"`) || !strings.Contains(lines[0], `"t":1.5`) {
		t.Fatalf("events %q", ev)
	}

	vr, err := f.s.Verify(context.Background(), w.ID())
	must(t, err)
	if !vr.OK || vr.Chunks != 2 {
		t.Fatalf("verify %+v", vr)
	}
	info, err := f.s.Info(context.Background(), w.ID())
	must(t, err)
	if !info.Sealed || info.Ended == nil || info.Head != vr.Head || info.Duration != 3.5 || info.SessionID == "" {
		t.Fatalf("info %+v", info)
	}
	types := f.audit.Types()
	if len(types) != 1 || types[0] != audit.TRecSealed {
		t.Fatalf("audit %v", types)
	}
	se := f.audit.Events[0]
	if se.Data["head"] != vr.Head || se.Subject.ID != w.ID() || se.Session != w.meta.SessionID || se.Seq != vr.SealedSeq {
		t.Fatalf("sealed event %+v / %+v", se, vr)
	}
	_, m, err := VerifyDir(w.dir)
	must(t, err)
	if se.Data["events_head"] != m.Events.Head || se.Data["chunks"] != 1 || se.Data["bytes"] != m.Cast.Bytes || se.Data["mode"] != "full" {
		t.Fatalf("sealed data %v", se.Data)
	}
	if !strings.HasPrefix(w.dir, filepath.Join(f.dir, "2026", "11")) {
		t.Fatalf("dir %s", w.dir)
	}
}

func TestChunkRotation(t *testing.T) {
	t.Run("size", func(t *testing.T) {
		f := newFixture(t)
		f.s.chunkSize = 1024
		w := f.start(t, meta(core.RecordFull, false))
		var want strings.Builder
		for i := 0; i < 100; i++ {
			line := fmt.Sprintf("line %03d %s\n", i, strings.Repeat("x", 80))
			want.WriteString(line)
			must(t, w.Output([]byte(line)))
		}
		must(t, w.Close())
		m := w.snapshot()
		if len(m.Cast.Chunks) < 9 {
			t.Fatalf("expected many chunks, got %d", len(m.Cast.Chunks))
		}
		for _, c := range m.Cast.Chunks[:len(m.Cast.Chunks)-1] {
			if c.Size < 1024 || c.Size > 1024+200 {
				t.Fatalf("chunk size %d", c.Size)
			}
		}
		_, out := castOutput(t, readCast(t, f, w.ID()))
		if out["o"] != want.String() {
			t.Fatal("content mismatch")
		}
		vr, err := f.s.Verify(context.Background(), w.ID())
		must(t, err)
		if !vr.OK || vr.Chunks != len(m.Cast.Chunks) {
			t.Fatalf("verify %+v", vr)
		}
	})
	t.Run("time", func(t *testing.T) {
		f := newFixture(t)
		w := f.start(t, meta(core.RecordFull, false))
		must(t, w.Output([]byte("a")))
		f.clk.Advance(31 * time.Second)
		must(t, w.Output([]byte("b"))) // rotates before writing
		if n := len(w.snapshot().Cast.Chunks); n != 1 {
			t.Fatalf("chunks after write rotation: %d", n)
		}
		f.clk.Advance(31 * time.Second)
		must(t, w.tick()) // background rotation
		if n := len(w.snapshot().Cast.Chunks); n != 2 {
			t.Fatalf("chunks after tick rotation: %d", n)
		}
		// Completed chunks are readable while the recording runs.
		_, out := castOutput(t, readCast(t, f, w.ID()))
		if out["o"] != "ab" {
			t.Fatalf("live open %q", out)
		}
		// Running and not yet checkpointed: consistent but not anchored, hence not OK.
		vr, err := f.s.Verify(context.Background(), w.ID())
		must(t, err)
		if vr.OK || vr.Status != StatusUnverified || vr.Chunks != 2 {
			t.Fatalf("live verify %+v", vr)
		}
		f.clk.Advance(5 * time.Minute)
		must(t, w.tick()) // recording.checkpoint
		vr, err = f.s.Verify(context.Background(), w.ID())
		must(t, err)
		if vr.OK || vr.Status != StatusPartial || vr.AnchorSeq == 0 {
			t.Fatalf("live verify after checkpoint %+v", vr)
		}
		must(t, w.Close())
		vr, err = f.s.Verify(context.Background(), w.ID())
		must(t, err)
		if !vr.OK || vr.Status != StatusSealed || vr.SealedSeq == 0 {
			t.Fatalf("verify after seal %+v", vr)
		}
	})
}

func TestCheckpoints(t *testing.T) {
	f := newFixture(t)
	w := f.start(t, meta(core.RecordFull, false))
	must(t, w.Output([]byte("uptime\n")))
	f.clk.Advance(5 * time.Minute)
	must(t, w.tick())
	if got := f.audit.Types(); len(got) != 1 || got[0] != audit.TRecCheckpoint {
		t.Fatalf("audit %v", got)
	}
	m := w.snapshot()
	cp := f.audit.Events[0]
	if cp.Data["head"] != m.Cast.Head || cp.Data["events_head"] != m.Events.Head || len(m.Checkpoints) != 1 || m.Checkpoints[0].Seq != cp.Seq {
		t.Fatalf("checkpoint %v manifest %+v", cp.Data, m.Checkpoints)
	}
	// No new data → no new checkpoint.
	f.clk.Advance(5 * time.Minute)
	must(t, w.tick())
	if n := len(f.audit.Types()); n != 1 {
		t.Fatalf("idle checkpoint emitted: %d", n)
	}
	must(t, w.Event("exec", map[string]any{"command": "ls"}))
	f.clk.Advance(5 * time.Minute)
	must(t, w.tick())
	must(t, w.Close())
	if got := f.audit.Types(); strings.Join(got, ",") != "recording.checkpoint,recording.checkpoint,recording.sealed" {
		t.Fatalf("audit %v", got)
	}
}

func TestEmitFailure(t *testing.T) {
	t.Run("close", func(t *testing.T) {
		f := newFixture(t)
		w := f.start(t, meta(core.RecordFull, false))
		must(t, w.Output([]byte("x")))
		f.audit.Fail = errors.New("disk full")
		if err := w.Close(); err == nil || !strings.Contains(err.Error(), "disk full") {
			t.Fatalf("close err %v", err)
		}
		info, err := f.s.Info(context.Background(), w.ID())
		must(t, err)
		if info.Sealed {
			t.Fatal("sealed despite emit failure")
		}
	})
	t.Run("checkpoint", func(t *testing.T) {
		f := newFixture(t)
		w := f.start(t, meta(core.RecordFull, false))
		must(t, w.Output([]byte("x")))
		f.audit.Fail = errors.New("audit down")
		f.clk.Advance(6 * time.Minute)
		if err := w.tick(); err == nil {
			t.Fatal("tick succeeded")
		}
		if err := w.Output([]byte("y")); err == nil {
			t.Fatal("output accepted after failed checkpoint")
		}
		if err := w.Event("exec", nil); err == nil {
			t.Fatal("event accepted after failed checkpoint")
		}
		w.Close()
	})
}

func TestWriteFailureIsFatal(t *testing.T) {
	f := newFixture(t)
	f.s.chunkSize = 64
	w := f.start(t, meta(core.RecordFull, false))
	must(t, os.RemoveAll(w.dir))
	var err error
	for i := 0; i < 10 && err == nil; i++ {
		err = w.Output([]byte(strings.Repeat("z", 32)))
	}
	if err == nil {
		t.Fatal("writes kept succeeding after the directory vanished")
	}
	if err := w.Output([]byte("more")); err == nil {
		t.Fatal("recording not failed")
	}
	if err := w.Close(); err == nil {
		t.Fatal("close hid the write error")
	}
}

func TestModes(t *testing.T) {
	tests := []struct {
		name      string
		mode      string
		input     bool
		wantCast  bool
		wantInput bool
	}{
		{"full", core.RecordFull, false, true, false},
		{"full+input", core.RecordFull, true, true, true},
		{"empty mode means full", "", false, true, false},
		{"metadata", core.RecordMetadata, true, false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t)
			w := f.start(t, meta(tt.mode, tt.input))
			must(t, w.Output([]byte("secret output\n")))
			must(t, w.Input([]byte("typed password\r")))
			must(t, w.Resize(90, 20))
			must(t, w.Event("channel.opened", map[string]any{"type": "session"}))
			must(t, w.Close())
			casts, _ := filepath.Glob(filepath.Join(w.dir, "cast-*"))
			if (len(casts) > 0) != tt.wantCast {
				t.Fatalf("cast files %v", casts)
			}
			rc, err := f.s.Open(context.Background(), w.ID())
			if !tt.wantCast {
				if !errors.Is(err, ErrNoContent) {
					t.Fatalf("open err %v", err)
				}
			} else {
				_, out := castOutput(t, readAll(t, rc, err))
				if (out["i"] != "") != tt.wantInput {
					t.Fatalf("input %q", out["i"])
				}
			}
			ev := readEvents(t, f, w.ID())
			if !strings.Contains(ev, "channel.opened") {
				t.Fatalf("events %q", ev)
			}
			// No terminal content anywhere on disk in metadata mode (manifest + events only).
			if !tt.wantCast {
				all := dirContent(t, w.dir)
				if strings.Contains(all, "secret output") || strings.Contains(all, "typed password") {
					t.Fatal("terminal content written in metadata mode")
				}
				hits, err := f.s.Search(context.Background(), "secret", 10)
				must(t, err)
				if len(hits) != 0 {
					t.Fatalf("metadata mode indexed output: %v", hits)
				}
			}
			vr, err := f.s.Verify(context.Background(), w.ID())
			must(t, err)
			if !vr.OK {
				t.Fatalf("verify %+v", vr)
			}
		})
	}
}

// dirContent returns all files of a recording, chunks decompressed.
func dirContent(t *testing.T, dir string) string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	must(t, err)
	dec, _ := zstd.NewReader(nil)
	defer dec.Close()
	var sb strings.Builder
	for _, e := range ents {
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		must(t, err)
		if strings.HasSuffix(e.Name(), ".zst") {
			b, err = dec.DecodeAll(b, nil)
			must(t, err)
		}
		sb.Write(b)
	}
	return sb.String()
}

func TestTamper(t *testing.T) {
	recompress := func(t *testing.T, path string, mutate func([]byte) []byte) {
		dec, _ := zstd.NewReader(nil)
		defer dec.Close()
		raw, err := os.ReadFile(path)
		must(t, err)
		plain, err := dec.DecodeAll(raw, nil)
		must(t, err)
		enc, _ := zstd.NewWriter(nil)
		must(t, os.WriteFile(path, enc.EncodeAll(mutate(plain), nil), 0o600))
	}
	tests := []struct {
		name    string
		tamper  func(t *testing.T, dir string)
		wantErr string
	}{
		{"none", func(*testing.T, string) {}, ""},
		{"modify chunk content (same length)", func(t *testing.T, dir string) {
			recompress(t, filepath.Join(dir, "cast-000002.zst"), func(b []byte) []byte {
				return bytes.Replace(b, []byte("chunk"), []byte("CHUNK"), 1)
			})
		}, "cast chunk 2: content hash mismatch"},
		{"truncate chunk content", func(t *testing.T, dir string) {
			recompress(t, filepath.Join(dir, "cast-000002.zst"), func(b []byte) []byte { return b[:len(b)/2] })
		}, "cast chunk 2: size"},
		{"corrupt compressed bytes", func(t *testing.T, dir string) {
			p := filepath.Join(dir, "cast-000001.zst")
			b, _ := os.ReadFile(p)
			b[len(b)/2] ^= 0xff
			must(t, os.WriteFile(p, b, 0o600))
		}, "cast chunk 1:"},
		{"delete chunk", func(t *testing.T, dir string) {
			must(t, os.Remove(filepath.Join(dir, "cast-000003.zst")))
		}, "cast chunk 3: file missing"},
		{"swap chunks", func(t *testing.T, dir string) {
			a, b := filepath.Join(dir, "cast-000001.zst"), filepath.Join(dir, "cast-000002.zst")
			must(t, os.Rename(a, a+".x"))
			must(t, os.Rename(b, a))
			must(t, os.Rename(a+".x", b))
		}, "cast chunk 1:"},
		{"drop chunk from manifest", func(t *testing.T, dir string) {
			editManifest(t, dir, func(m *Manifest) { m.Cast.Chunks = m.Cast.Chunks[:len(m.Cast.Chunks)-1] })
		}, "cast: head mismatch"},
		{"remove chunk from manifest and disk (tail)", func(t *testing.T, dir string) {
			var last string
			editManifest(t, dir, func(m *Manifest) {
				last = m.Cast.Chunks[len(m.Cast.Chunks)-1].File
				m.Cast.Chunks = m.Cast.Chunks[:len(m.Cast.Chunks)-1]
			})
			os.Remove(filepath.Join(dir, last))
		}, "cast: head mismatch"},
		{"reorder manifest entries", func(t *testing.T, dir string) {
			editManifest(t, dir, func(m *Manifest) { m.Cast.Chunks[0], m.Cast.Chunks[1] = m.Cast.Chunks[1], m.Cast.Chunks[0] })
		}, "cast chunk 1: index 2 out of order"},
		{"unlisted extra chunk", func(t *testing.T, dir string) {
			b, _ := os.ReadFile(filepath.Join(dir, "cast-000001.zst"))
			must(t, os.WriteFile(filepath.Join(dir, "cast-000099.zst"), b, 0o600))
		}, "not listed in the manifest"},
		{"modify event track", func(t *testing.T, dir string) {
			recompress(t, filepath.Join(dir, "events-000001.zst"), func(b []byte) []byte {
				return bytes.Replace(b, []byte("/etc/hosts"), []byte("/etc/hostz"), 1)
			})
		}, "events chunk 1: content hash mismatch"},
		{"manifest of another recording", func(t *testing.T, dir string) {
			editManifest(t, dir, func(m *Manifest) { m.ID = "rec_0193d2c47b1e7c2a9e553f0c2a1b9d10" })
		}, "cast: genesis mismatch"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t)
			f.s.chunkSize = 256
			w := f.start(t, meta(core.RecordFull, false))
			for i := 0; i < 20; i++ {
				must(t, w.Output([]byte(fmt.Sprintf("chunk test line %02d %s\n", i, strings.Repeat("-", 40)))))
			}
			must(t, w.Event("sftp.op", map[string]any{"op": "open", "path": "/etc/hosts"}))
			must(t, w.Close())
			tt.tamper(t, w.dir)
			vr, _, err := VerifyDir(w.dir)
			must(t, err)
			if tt.wantErr == "" {
				if !vr.OK {
					t.Fatalf("untampered: %+v", vr)
				}
				return
			}
			if vr.OK || !strings.Contains(vr.Error, tt.wantErr) {
				t.Fatalf("want error containing %q, got %+v", tt.wantErr, vr)
			}
			// The Store API reports the same.
			sv, err := f.s.Verify(context.Background(), w.ID())
			if err == nil && sv.OK {
				t.Fatalf("store verify OK after tamper")
			}
		})
	}
}

func editManifest(t *testing.T, dir string, fn func(*Manifest)) {
	t.Helper()
	m, err := ReadManifest(dir)
	must(t, err)
	fn(m)
	b, _ := json.Marshal(m)
	must(t, os.WriteFile(filepath.Join(dir, ManifestFile), b, 0o600))
}

func TestOpenDetectsTamper(t *testing.T) {
	f := newFixture(t)
	w := f.start(t, meta(core.RecordFull, false))
	must(t, w.Output([]byte("original text\n")))
	must(t, w.Close())
	p := filepath.Join(w.dir, "cast-000001.zst")
	dec, _ := zstd.NewReader(nil)
	raw, _ := os.ReadFile(p)
	plain, _ := dec.DecodeAll(raw, nil)
	enc, _ := zstd.NewWriter(nil)
	must(t, os.WriteFile(p, enc.EncodeAll(bytes.Replace(plain, []byte("original"), []byte("modified"), 1), nil), 0o600))
	rc, err := f.s.Open(context.Background(), w.ID())
	must(t, err)
	defer rc.Close()
	if _, err := io.ReadAll(rc); err == nil || !strings.Contains(err.Error(), "integrity check failed") {
		t.Fatalf("read err %v", err)
	}
}

func TestConcurrentWrites(t *testing.T) {
	f := newFixture(t)
	f.s.chunkSize = 4096
	w := f.start(t, meta(core.RecordFull, true))
	const goroutines, per = 16, 200
	var wg sync.WaitGroup
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < per; i++ {
				line := fmt.Sprintf("g%02d-i%03d\n", g, i)
				var err error
				switch i % 4 {
				case 0:
					err = w.Event("exec", map[string]any{"g": g, "i": i})
				case 1:
					err = w.Input([]byte(line))
				default:
					err = w.Output([]byte(line))
				}
				if err != nil {
					t.Error(err)
					return
				}
				if i%50 == 0 {
					f.s.Info(context.Background(), w.ID())
					f.s.Verify(context.Background(), w.ID())
					w.tick()
				}
			}
		}(g)
	}
	wg.Wait()
	must(t, w.Close())
	_, out := castOutput(t, readCast(t, f, w.ID()))
	for g := 0; g < goroutines; g++ {
		for i := 0; i < per; i++ {
			line := fmt.Sprintf("g%02d-i%03d\n", g, i)
			switch i % 4 {
			case 0:
			case 1:
				if !strings.Contains(out["i"], line) {
					t.Fatalf("missing input %q", line)
				}
			default:
				if !strings.Contains(out["o"], line) {
					t.Fatalf("missing output %q", line)
				}
			}
		}
	}
	ev := readEvents(t, f, w.ID())
	if n := strings.Count(ev, "\n"); n != goroutines*per/4 {
		t.Fatalf("events: %d lines", n)
	}
	vr, err := f.s.Verify(context.Background(), w.ID())
	must(t, err)
	if !vr.OK {
		t.Fatalf("verify %+v", vr)
	}
}

func TestSearch(t *testing.T) {
	f := newFixture(t)
	w := f.start(t, meta(core.RecordFull, false))
	must(t, w.Output([]byte("$ df -h\r\n")))
	f.clk.Advance(2 * time.Second)
	must(t, w.Output([]byte("\x1b[1;31mERR")))
	must(t, w.Output([]byte("OR\x1b[0m: /dev/sda1 disk full\r\n\x1b]0;title\x07")))
	must(t, w.Close())
	w2 := f.start(t, meta(core.RecordFull, false))
	must(t, w2.Output([]byte("nothing to see\n")))
	defer w2.Close()

	tests := []struct {
		q       string
		want    int
		snippet string
	}{
		{"error", 1, "ERROR: /dev/sda1 disk full"},
		{"disk FULL", 1, "disk full"},
		{"sda1 error", 1, ""},
		{"title", 0, ""},
		{"31m", 0, ""},
		{"see", 0, ""}, // w2 still running, rows not flushed yet
		{"", 0, ""},
		{`" OR ( NEAR`, 0, ""},
		{`disk*`, 1, ""}, // "*" is a separator for the tokenizer, not a prefix operator
	}
	for _, tt := range tests {
		t.Run(tt.q, func(t *testing.T) {
			hits, err := f.s.Search(context.Background(), tt.q, 10)
			must(t, err)
			if len(hits) != tt.want {
				t.Fatalf("hits %+v", hits)
			}
			if tt.want > 0 {
				h := hits[0]
				if h.RecordingID != w.ID() || h.SessionID != w.meta.SessionID || h.Offset != 2 {
					t.Fatalf("hit %+v", h)
				}
				if tt.snippet != "" && !strings.Contains(h.Snippet, tt.snippet) {
					t.Fatalf("snippet %q", h.Snippet)
				}
			}
		})
	}
}

func TestStripper(t *testing.T) {
	tests := []struct{ in, want string }{
		{"plain", "plain"},
		{"\x1b[31mred\x1b[0m", "red"},
		{"a\tb\r\n", "a b\n"},
		{"\x1b]0;window title\x07after", "after"},
		{"\x1b]8;;http://ferret.example.com\x1b\\link\x1b]8;;\x1b\\", "link"},
		{"\x1bPq#0;2;0;0;0\x1b\\x", "x"},
		{"\x1b(Bok", "ok"},
		{"\x1b=keypad\x1b>", "keypad"},
		{"back\x08\x7fspace", "backspace"},
		{"ümlaut", "ümlaut"},
	}
	for _, tt := range tests {
		var s stripper
		if got := string(s.strip([]byte(tt.in))); got != tt.want {
			t.Errorf("strip(%q) = %q, want %q", tt.in, got, tt.want)
		}
		// byte-by-byte feeding gives the same result (state survives splits)
		var s2 stripper
		var got []byte
		for i := 0; i < len(tt.in); i++ {
			got = append(got, s2.strip([]byte{tt.in[i]})...)
		}
		if string(got) != tt.want {
			t.Errorf("split strip(%q) = %q", tt.in, got)
		}
	}
}

func TestFTSQuery(t *testing.T) {
	tests := []struct{ in, want string }{
		{"", ""},
		{"  disk   full ", `"disk" "full"`},
		{`a"b`, `"a""b"`},
		{"OR NOT", `"OR" "NOT"`},
	}
	for _, tt := range tests {
		if got := ftsQuery(tt.in); got != tt.want {
			t.Errorf("ftsQuery(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestPrune(t *testing.T) {
	f := newFixture(t)
	old := f.start(t, meta(core.RecordFull, false))
	must(t, old.Output([]byte("old session output\n")))
	must(t, old.Close())
	f.clk.Advance(48 * time.Hour)
	running := f.start(t, meta(core.RecordFull, false))
	must(t, running.Output([]byte("running\n")))
	recent := f.start(t, meta(core.RecordFull, false))
	must(t, recent.Close())

	n, err := f.s.Prune(context.Background(), f.clk.Now().Add(-time.Hour))
	must(t, err)
	if n != 1 {
		t.Fatalf("pruned %d", n)
	}
	if _, err := os.Stat(old.dir); !os.IsNotExist(err) {
		t.Fatalf("old dir still there: %v", err)
	}
	if _, err := f.s.Info(context.Background(), old.ID()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("info after prune: %v", err)
	}
	hits, err := f.s.Search(context.Background(), "old", 10)
	must(t, err)
	if len(hits) != 0 {
		t.Fatalf("index rows survived prune: %v", hits)
	}
	// Everything older than "now + 1h": the running recording must survive.
	n, err = f.s.Prune(context.Background(), f.clk.Now().Add(time.Hour))
	must(t, err)
	if n != 1 {
		t.Fatalf("pruned %d", n)
	}
	if _, err := f.s.Info(context.Background(), running.ID()); err != nil {
		t.Fatalf("running recording pruned: %v", err)
	}
	must(t, running.Close())
}

func TestInvalidIDs(t *testing.T) {
	f := newFixture(t)
	for _, id := range []string{"", "../etc", "rec_../../x", "rec_", "s_123", "rec_ABC"} {
		if _, err := f.s.Info(context.Background(), id); !errors.Is(err, ErrNotFound) {
			t.Errorf("Info(%q) = %v", id, err)
		}
	}
}

func TestWalk(t *testing.T) {
	f := newFixture(t)
	a := f.start(t, meta(core.RecordFull, false))
	must(t, a.Close())
	f.clk.Advance(40 * 24 * time.Hour)
	b := f.start(t, meta(core.RecordMetadata, false))
	must(t, b.Close())
	var got []string
	must(t, Walk(f.dir, func(dir string, m *Manifest, err error) error {
		must(t, err)
		got = append(got, m.ID)
		return nil
	}))
	if len(got) != 2 || got[0] != a.ID() || got[1] != b.ID() {
		t.Fatalf("walk %v", got)
	}
}

func readCast(t *testing.T, f *fixture, id string) string {
	t.Helper()
	rc, err := f.s.Open(context.Background(), id)
	return readAll(t, rc, err)
}

func readEvents(t *testing.T, f *fixture, id string) string {
	t.Helper()
	rc, err := f.s.Events(context.Background(), id)
	return readAll(t, rc, err)
}
