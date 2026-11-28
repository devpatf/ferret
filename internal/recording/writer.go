package recording

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/klauspost/compress/zstd"

	"github.com/devpatf/ferret/internal/audit"
	"github.com/devpatf/ferret/internal/core"
	"github.com/devpatf/ferret/internal/store"
)

var errClosed = errors.New("recording: closed")

// track is one chunk chain (cast or events). Not safe for concurrent use; guarded by writer.mu.
type track struct {
	name    string
	dir     string
	genesis [32]byte
	head    [32]byte
	chunks  []Chunk
	bytes   int64

	// current (open) chunk
	enc       *zstd.Encoder
	f         *os.File
	cw        *countingWriter
	open      bool
	broken    bool
	chunkHash hash.Hash
	headHash  hash.Hash
	size      int64
	opened    time.Time
	tStart    float64
	tEnd      float64
}

type countingWriter struct {
	w *os.File
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

func newTrack(name, dir, id string) *track {
	g := Genesis(name, id)
	return &track{name: name, dir: dir, genesis: g, head: g}
}

func chunkFile(track string, index int) string { return fmt.Sprintf("%s-%06d.zst", track, index) }

func (t *track) partPath() string {
	return filepath.Join(t.dir, chunkFile(t.name, len(t.chunks)+1)+".part")
}

func (t *track) openChunk(now time.Time, rel float64) error {
	f, err := os.OpenFile(t.partPath(), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	t.f = f
	t.cw = &countingWriter{w: f}
	if t.enc == nil {
		enc, err := zstd.NewWriter(t.cw,
			zstd.WithEncoderConcurrency(1),
			zstd.WithLowerEncoderMem(true),
			zstd.WithWindowSize(1<<19),
			zstd.WithEncoderCRC(true))
		if err != nil {
			f.Close()
			return err
		}
		t.enc = enc
	} else {
		t.enc.Reset(t.cw)
	}
	t.chunkHash = sha256.New()
	t.headHash = sha256.New()
	t.headHash.Write(t.head[:])
	t.size = 0
	t.opened = now
	t.tStart = rel
	t.tEnd = rel
	t.open = true
	return nil
}

// write appends p to the open chunk (opening one if needed).
func (t *track) write(p []byte, now time.Time, rel float64) error {
	if t.broken {
		return errors.New("track broken")
	}
	if !t.open {
		if err := t.openChunk(now, rel); err != nil {
			t.broken = true
			return err
		}
	}
	t.chunkHash.Write(p)
	t.headHash.Write(p)
	if _, err := t.enc.Write(p); err != nil {
		t.broken = true
		return err
	}
	t.size += int64(len(p))
	t.tEnd = rel
	return nil
}

// flush pushes buffered compressed data to the .part file (no fsync, no chain update).
func (t *track) flush() error {
	if !t.open || t.broken {
		return nil
	}
	if err := t.enc.Flush(); err != nil {
		t.broken = true
		return err
	}
	return nil
}

// finish completes the open chunk: finalize the zstd frame, fsync, rename, fsync dir, advance
// the chain. Afterwards the chunk counts as part of the recording.
func (t *track) finish() error {
	if !t.open {
		return nil
	}
	if t.broken {
		t.abort()
		return errors.New("track broken")
	}
	part := t.partPath()
	index := len(t.chunks) + 1
	final := filepath.Join(t.dir, chunkFile(t.name, index))
	err := t.enc.Close()
	if err == nil {
		err = t.f.Sync()
	}
	if cerr := t.f.Close(); err == nil {
		err = cerr
	}
	t.open = false
	t.f = nil
	if err == nil {
		err = os.Rename(part, final)
	}
	if err == nil {
		err = syncDir(t.dir)
	}
	if err != nil {
		t.broken = true
		return err
	}
	var head [32]byte
	copy(head[:], t.headHash.Sum(nil))
	t.head = head
	t.bytes += t.size
	t.chunks = append(t.chunks, Chunk{
		Index: index, File: chunkFile(t.name, index), Size: t.size, StoredSize: t.cw.n,
		SHA256: hex.EncodeToString(t.chunkHash.Sum(nil)), Head: hexHash(head),
		TStart: t.tStart, TEnd: t.tEnd,
	})
	return nil
}

// abort closes the open chunk without adding it to the chain (the .part file stays for forensics).
func (t *track) abort() {
	if t.open {
		t.f.Close()
		t.open = false
		t.f = nil
	}
	t.broken = true
}

func (t *track) manifest() TrackManifest {
	return TrackManifest{
		Genesis: hexHash(t.genesis), Head: hexHash(t.head), Bytes: t.bytes,
		Chunks: append([]Chunk{}, t.chunks...),
	}
}

// writer is one active recording. It implements core.Recording.
type writer struct {
	s       *Store
	id      string
	rel     string // dir relative to Store.dir
	dir     string
	meta    core.SessionMeta
	mode    string
	started time.Time

	mu          sync.Mutex
	cast        *track
	events      *track
	lastRel     float64
	carryO      []byte
	carryI      []byte
	err         error // first write error; makes the recording failed
	closed      bool
	closeErr    error
	ended       *time.Time
	sealed      bool
	sealedSeq   int64
	sealedAt    *time.Time
	incomplete  bool
	lastCP      time.Time
	lastCPHeads string
	checkpoints []CheckpointRef
	idx         lineIndexer
	done        chan struct{}
}

var _ core.Recording = (*writer)(nil)

type castHeader struct {
	Version   int               `json:"version"`
	Width     int               `json:"width"`
	Height    int               `json:"height"`
	Timestamp int64             `json:"timestamp"`
	Env       map[string]string `json:"env,omitempty"`
	Title     string            `json:"title,omitempty"`
}

func newWriter(s *Store, id, rel, dir string, meta core.SessionMeta, started time.Time) (*writer, error) {
	mode := meta.Spec.Mode
	if mode != core.RecordMetadata {
		mode = core.RecordFull // unknown/empty modes record everything (fail towards more evidence)
	}
	if meta.Cols <= 0 {
		meta.Cols = 80
	}
	if meta.Rows <= 0 {
		meta.Rows = 24
	}
	w := &writer{
		s: s, id: id, rel: rel, dir: dir, meta: meta, mode: mode, started: started,
		cast: newTrack(TrackCast, dir, id), events: newTrack(TrackEvents, dir, id),
		lastCP: s.now(), done: make(chan struct{}),
	}
	w.lastCPHeads = w.headsKey()
	if mode == core.RecordFull {
		h := castHeader{Version: 2, Width: meta.Cols, Height: meta.Rows, Timestamp: started.Unix()}
		if meta.Term != "" {
			h.Env = map[string]string{"TERM": meta.Term}
		}
		if meta.Login != "" || meta.TargetName != "" {
			h.Title = meta.Login + "@" + meta.TargetName
		}
		line, err := json.Marshal(h)
		if err != nil {
			return nil, err
		}
		if err := w.cast.write(append(line, '\n'), s.now(), 0); err != nil {
			w.cast.abort()
			return nil, fmt.Errorf("recording: %w", err)
		}
	}
	if err := w.writeManifest(); err != nil {
		w.abort()
		return nil, fmt.Errorf("recording: %w", err)
	}
	return w, nil
}

func (w *writer) ID() string { return w.id }

// relNow returns the monotonic relative time in seconds (microsecond resolution).
func (w *writer) relNow(now time.Time) float64 {
	r := math.Round(now.Sub(w.started).Seconds()*1e6) / 1e6
	if r < w.lastRel {
		r = w.lastRel
	}
	w.lastRel = r
	return r
}

// check returns the error to report for a write on a closed or failed recording.
func (w *writer) check() error {
	if w.closed {
		return errClosed
	}
	return w.err
}

func (w *writer) fail(err error) error {
	if w.err == nil {
		w.err = fmt.Errorf("recording %s: %w", w.id, err)
		w.incomplete = true
		w.s.log.Error("recording failed", "recording", w.id, "session", w.meta.SessionID, "err", err)
	}
	return w.err
}

// writeTrack writes one record line, rotating chunks by age before and by size after.
func (w *writer) writeTrack(t *track, line []byte, now time.Time, rel float64) error {
	if t.open && now.Sub(t.opened) >= w.s.chunkAge {
		if err := w.finishTrack(t); err != nil {
			return err
		}
	}
	if err := t.write(line, now, rel); err != nil {
		return w.fail(err)
	}
	if t.size >= w.s.chunkSize {
		return w.finishTrack(t)
	}
	return nil
}

func (w *writer) finishTrack(t *track) error {
	if !t.open {
		return nil
	}
	if err := t.finish(); err != nil {
		return w.fail(err)
	}
	w.idx.flush(w.s, w.id)
	if err := w.writeManifest(); err != nil {
		return w.fail(err)
	}
	return nil
}

// carry splits off an incomplete trailing UTF-8 sequence so multi-byte characters split across
// writes are not mangled when encoded as JSON strings.
func carry(buf *[]byte, p []byte) []byte {
	data := p
	if len(*buf) > 0 {
		data = append(append([]byte{}, *buf...), p...)
		*buf = nil
	}
	n := len(data)
	for i := n - 1; i >= 0 && i >= n-utf8.UTFMax; i-- {
		if utf8.RuneStart(data[i]) {
			if !utf8.FullRune(data[i:]) {
				*buf = append([]byte{}, data[i:]...)
				data = data[:i]
			}
			break
		}
	}
	return data
}

func castLine(rel float64, code string, data []byte) []byte {
	var b bytes.Buffer
	b.WriteByte('[')
	b.WriteString(strconv.FormatFloat(rel, 'f', 6, 64))
	b.WriteString(`,"` + code + `",`)
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.Encode(string(data)) // strings always encode; invalid UTF-8 becomes U+FFFD
	out := b.Bytes()
	out[len(out)-1] = ']' // replace the encoder's newline
	return append(out, '\n')
}

func (w *writer) Output(p []byte) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.check(); err != nil {
		return err
	}
	if w.mode == core.RecordMetadata || len(p) == 0 {
		return nil
	}
	return w.output("o", &w.carryO, p, true)
}

func (w *writer) Input(p []byte) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.check(); err != nil {
		return err
	}
	if w.mode == core.RecordMetadata || !w.meta.Spec.CaptureInput || len(p) == 0 {
		return nil
	}
	return w.output("i", &w.carryI, p, false)
}

func (w *writer) output(code string, buf *[]byte, p []byte, index bool) error {
	data := carry(buf, p)
	if len(data) == 0 {
		return nil
	}
	now := w.s.now()
	rel := w.relNow(now)
	if err := w.writeTrack(w.cast, castLine(rel, code, data), now, rel); err != nil {
		return err
	}
	if index {
		w.idx.feed(rel, data)
		if len(w.idx.pending) >= maxPendingRows {
			w.idx.flush(w.s, w.id)
		}
	}
	return nil
}

func (w *writer) Resize(cols, rows int) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.check(); err != nil {
		return err
	}
	if w.mode == core.RecordMetadata {
		return nil
	}
	now := w.s.now()
	rel := w.relNow(now)
	return w.writeTrack(w.cast, castLine(rel, "r", []byte(fmt.Sprintf("%dx%d", cols, rows))), now, rel)
}

type eventLine struct {
	T    float64        `json:"t"`
	Kind string         `json:"kind"`
	Data map[string]any `json:"data,omitempty"`
}

func (w *writer) Event(kind string, data map[string]any) error {
	if kind == "" {
		return errors.New("recording: event kind required")
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.check(); err != nil {
		return err
	}
	now := w.s.now()
	rel := w.relNow(now)
	line, err := json.Marshal(eventLine{T: rel, Kind: kind, Data: data})
	if err != nil {
		return fmt.Errorf("recording: event %s: %w", kind, err)
	}
	return w.writeTrack(w.events, append(line, '\n'), now, rel)
}

func (w *writer) headsKey() string { return hexHash(w.cast.head) + "/" + hexHash(w.events.head) }

func (w *writer) buildManifest() *Manifest {
	m := &Manifest{
		Format: FormatV1, ID: w.id, SessionID: w.meta.SessionID, User: w.meta.UserName,
		Target: w.meta.TargetName, Login: w.meta.Login, Mode: w.mode,
		CaptureInput: w.meta.Spec.CaptureInput, Cols: w.meta.Cols, Rows: w.meta.Rows, Term: w.meta.Term,
		Started: w.started, Ended: w.ended, Duration: w.lastRel,
		Cast: w.cast.manifest(), Events: w.events.manifest(),
		Checkpoints: append([]CheckpointRef{}, w.checkpoints...),
		Sealed:      w.sealed, SealedSeq: w.sealedSeq, SealedAt: w.sealedAt, Incomplete: w.incomplete,
	}
	return m
}

func (w *writer) snapshot() *Manifest {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buildManifest()
}

func (w *writer) writeManifest() error {
	b, err := json.MarshalIndent(w.buildManifest(), "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(w.dir, ManifestFile), append(b, '\n'))
}

func (w *writer) eventData() map[string]any {
	return map[string]any{
		"recording":    w.id,
		"dir":          filepath.ToSlash(w.rel),
		"mode":         w.mode,
		"head":         hexHash(w.cast.head),
		"chunks":       len(w.cast.chunks),
		"bytes":        w.cast.bytes,
		"events_head":  hexHash(w.events.head),
		"event_chunks": len(w.events.chunks),
		"event_bytes":  w.events.bytes,
		"duration":     w.lastRel,
	}
}

func (w *writer) emit(typ string, data map[string]any, outcome string) (audit.Event, error) {
	ctx, cancel := context.WithTimeout(context.Background(), emitTimeout)
	defer cancel()
	return w.s.audit.Emit(ctx, audit.Event{
		Type: typ, Severity: audit.SevInfo, Actor: audit.Actor{Kind: audit.ActorSystem},
		Subject: &audit.Subject{Kind: "recording", ID: w.id, Name: w.meta.TargetName, Login: w.meta.Login},
		Session: w.meta.SessionID, Outcome: outcome, Data: data,
	})
}

func (w *writer) loop() {
	t := time.NewTicker(w.s.tick)
	defer t.Stop()
	for {
		select {
		case <-w.done:
			return
		case <-t.C:
			w.tick()
		}
	}
}

// tick rotates chunks older than chunkAge, flushes compressed data and the search index, and
// writes a recording.checkpoint when checkpointEvery has elapsed and the heads changed.
func (w *writer) tick() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.check(); err != nil {
		return err
	}
	now := w.s.now()
	for _, t := range []*track{w.cast, w.events} {
		if t.open && now.Sub(t.opened) >= w.s.chunkAge {
			if err := w.finishTrack(t); err != nil {
				return err
			}
		} else if err := t.flush(); err != nil {
			return w.fail(err)
		}
	}
	w.idx.flush(w.s, w.id)
	if now.Sub(w.lastCP) >= w.s.checkpointEvery {
		return w.checkpoint(now)
	}
	return nil
}

func (w *writer) checkpoint(now time.Time) error {
	for _, t := range []*track{w.cast, w.events} {
		if err := w.finishTrack(t); err != nil {
			return err
		}
	}
	w.lastCP = now
	if w.headsKey() == w.lastCPHeads {
		return nil // nothing new to anchor
	}
	ev, err := w.emit(audit.TRecCheckpoint, w.eventData(), audit.OutcomeSuccess)
	if err != nil {
		return w.fail(fmt.Errorf("emit %s: %w", audit.TRecCheckpoint, err))
	}
	w.lastCPHeads = w.headsKey()
	w.checkpoints = append(w.checkpoints, CheckpointRef{
		Seq: ev.Seq, At: now, Head: hexHash(w.cast.head), EventsHead: hexHash(w.events.head),
		Chunks: len(w.cast.chunks), EventChunks: len(w.events.chunks),
	})
	if err := w.writeManifest(); err != nil {
		return w.fail(err)
	}
	return nil
}

// Close finalizes all chunks, emits recording.sealed with the chain heads and records its seq in
// the manifest. It returns the first write error of the recording (if any) joined with errors
// from sealing. Calling Close again returns the same result.
func (w *writer) Close() error {
	w.mu.Lock()
	if w.closed {
		err := w.closeErr
		w.mu.Unlock()
		return err
	}
	prior := w.err
	var errs []error
	if prior == nil && w.mode == core.RecordFull {
		// flush incomplete UTF-8 tails as they are
		now := w.s.now()
		for _, c := range []struct {
			code string
			buf  *[]byte
		}{{"o", &w.carryO}, {"i", &w.carryI}} {
			if len(*c.buf) > 0 {
				rel := w.relNow(now)
				if err := w.writeTrack(w.cast, castLine(rel, c.code, *c.buf), now, rel); err != nil {
					errs = append(errs, err)
				}
				*c.buf = nil
			}
		}
	}
	w.closed = true
	close(w.done)
	for _, t := range []*track{w.cast, w.events} {
		if t.broken {
			t.abort()
			continue
		}
		if err := t.finish(); err != nil {
			w.incomplete = true
			errs = append(errs, fmt.Errorf("recording %s: %w", w.id, err))
		}
	}
	w.idx.close(w.s, w.id)
	now := w.s.now()
	w.ended = &now
	if d := math.Round(now.Sub(w.started).Seconds()*1e6) / 1e6; d > w.lastRel {
		w.lastRel = d
	}
	if err := w.writeManifest(); err != nil {
		errs = append(errs, fmt.Errorf("recording %s: manifest: %w", w.id, err))
	}
	data := w.eventData()
	data["ended"] = now.Format(time.RFC3339Nano)
	outcome := audit.OutcomeSuccess
	if w.incomplete {
		data["incomplete"] = true
		outcome = audit.OutcomeFailure
	}
	ev, err := w.emit(audit.TRecSealed, data, outcome)
	if err != nil {
		errs = append(errs, fmt.Errorf("recording %s: emit %s: %w", w.id, audit.TRecSealed, err))
	} else {
		w.sealed = true
		w.sealedSeq = ev.Seq
		at := now
		w.sealedAt = &at
		if err := w.writeManifest(); err != nil {
			errs = append(errs, fmt.Errorf("recording %s: manifest: %w", w.id, err))
		}
	}
	if _, err := w.s.idx.Exec(`UPDATE recordings SET ended=?, sealed=? WHERE id=?`,
		store.FormatTime(now), w.sealed, w.id); err != nil {
		w.s.log.Warn("recording: index update failed", "recording", w.id, "err", err)
	}
	w.closeErr = errors.Join(append([]error{prior}, errs...)...)
	err = w.closeErr
	w.mu.Unlock()
	w.s.finished(w.id)
	return err
}

// abort tears down a writer that never became active.
func (w *writer) abort() {
	w.cast.abort()
	w.events.abort()
	w.closed = true
	select {
	case <-w.done:
	default:
		close(w.done)
	}
}
