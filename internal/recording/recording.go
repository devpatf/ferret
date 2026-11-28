// Package recording stores session recordings: an asciicast v2 stream plus a parallel Ferret
// event track, each written as zstd-compressed chunks that form a SHA-256 chain. The chain heads
// are anchored in the audit log through recording.checkpoint (every 5 minutes) and
// recording.sealed (on Close) events. A full-text index over the ANSI-stripped output is kept in
// an SQLite FTS5 database next to the recordings.
//
// The on-disk format is documented in docs/audit-format.md.
package recording

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/devpatf/ferret/internal/audit"
	"github.com/devpatf/ferret/internal/core"
	"github.com/devpatf/ferret/internal/ids"
	"github.com/devpatf/ferret/internal/store"
)

// ErrNotFound is returned for unknown recordings. It wraps store.ErrNotFound.
var ErrNotFound = fmt.Errorf("recording %w", store.ErrNotFound)

// ErrNoContent is returned by Open for recordings in metadata mode (no terminal content).
var ErrNoContent = errors.New("recording: no terminal content (metadata mode)")

// Defaults (spec §8).
const (
	defaultChunkSize       = 256 << 10
	defaultChunkAge        = 30 * time.Second
	defaultCheckpointEvery = 5 * time.Minute
	defaultTick            = 5 * time.Second
	emitTimeout            = 30 * time.Second
)

// Options configures a Store.
type Options struct {
	Dir   string        // <data_dir>/recordings
	Audit audit.Emitter // receives recording.checkpoint / recording.sealed (required)
	// Anchors looks up those events again for Verify. If nil and Audit implements AnchorSource
	// (*audit.Log does), Audit is used. Without it Verify reports every recording as unverified.
	Anchors AnchorSource
	Logger  *slog.Logger
	Now     func() time.Time
}

// Info summarizes a recording.
type Info struct {
	ID        string     `json:"id"`
	SessionID string     `json:"session_id"`
	Started   time.Time  `json:"started"`
	Ended     *time.Time `json:"ended"`
	Bytes     int64      `json:"bytes"`    // uncompressed asciicast bytes
	Chunks    int        `json:"chunks"`   // completed chunks (both tracks)
	Duration  float64    `json:"duration"` // seconds
	Head      string     `json:"head"`     // asciicast chain head (hex)
	Sealed    bool       `json:"sealed"`
}

// VerifyResult is the outcome of recomputing a recording's chunk chains and comparing them with
// the audit events that anchor them. OK means Status == StatusSealed.
type VerifyResult struct {
	OK     bool   `json:"ok"`
	Status string `json:"status"` // sealed | partial | unverified | failed (VerifyDir: unanchored)
	Chunks int    `json:"chunks"`
	Head   string `json:"head"`
	// SealedSeq is the audit seq of the matching recording.sealed event (never taken from the
	// manifest); AnchorSeq that of the event the recording was compared with.
	SealedSeq int64  `json:"sealed_seq"`
	AnchorSeq int64  `json:"anchor_seq,omitempty"`
	Error     string `json:"error,omitempty"`
}

// SearchHit is one full-text match in a recording's output.
type SearchHit struct {
	RecordingID string  `json:"recording_id"`
	SessionID   string  `json:"session_id"`
	Offset      float64 `json:"offset"` // seconds from the start of the recording
	Snippet     string  `json:"snippet"`
}

// Store manages recordings below Options.Dir. It implements core.Recorder.
type Store struct {
	dir     string
	audit   audit.Emitter
	anchors AnchorSource
	log     *slog.Logger
	now     func() time.Time
	idx     *sql.DB

	// tunables (tests shrink them)
	chunkSize       int64
	chunkAge        time.Duration
	checkpointEvery time.Duration
	tick            time.Duration

	mu     sync.Mutex
	active map[string]*writer
}

var _ core.Recorder = (*Store)(nil)

// New opens (and creates) the recordings directory and its search index.
func New(o Options) (*Store, error) {
	if o.Dir == "" {
		return nil, errors.New("recording: Options.Dir is required")
	}
	if o.Audit == nil {
		return nil, errors.New("recording: Options.Audit is required")
	}
	if o.Logger == nil {
		o.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Anchors == nil {
		o.Anchors, _ = o.Audit.(AnchorSource)
	}
	if err := os.MkdirAll(o.Dir, 0o700); err != nil {
		return nil, fmt.Errorf("recording: %w", err)
	}
	idx, err := openIndex(filepath.Join(o.Dir, "index.db"))
	if err != nil {
		return nil, err
	}
	return &Store{
		dir: o.Dir, audit: o.Audit, anchors: o.Anchors, log: o.Logger, idx: idx,
		now:             func() time.Time { return o.Now().UTC() },
		chunkSize:       defaultChunkSize,
		chunkAge:        defaultChunkAge,
		checkpointEvery: defaultCheckpointEvery,
		tick:            defaultTick,
		active:          map[string]*writer{},
	}, nil
}

// Close closes the search index. Active recordings must be closed by their owners first.
func (s *Store) Close() error { return s.idx.Close() }

// Start creates a new recording for a session.
func (s *Store) Start(ctx context.Context, meta core.SessionMeta) (core.Recording, error) {
	if meta.SessionID == "" {
		return nil, errors.New("recording: session id required")
	}
	id := ids.New(ids.Recording)
	started := meta.StartedAt.UTC()
	if started.IsZero() {
		started = s.now()
	}
	rel := filepath.Join(started.Format("2006"), started.Format("01"), id)
	dir := filepath.Join(s.dir, rel)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("recording: %w", err)
	}
	if err := syncDir(filepath.Dir(dir)); err != nil {
		return nil, fmt.Errorf("recording: %w", err)
	}
	w, err := newWriter(s, id, rel, dir, meta, started)
	if err != nil {
		os.RemoveAll(dir)
		return nil, err
	}
	if _, err := s.idx.ExecContext(ctx, `INSERT INTO recordings(id, session_id, dir, started) VALUES(?,?,?,?)`,
		id, meta.SessionID, filepath.ToSlash(rel), store.FormatTime(started)); err != nil {
		w.abort()
		os.RemoveAll(dir)
		return nil, fmt.Errorf("recording: index: %w", err)
	}
	s.mu.Lock()
	s.active[id] = w
	s.mu.Unlock()
	go w.loop()
	return w, nil
}

func (s *Store) finished(id string) {
	s.mu.Lock()
	delete(s.active, id)
	s.mu.Unlock()
}

func (s *Store) activeWriter(id string) *writer {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.active[id]
}

// validID accepts identifiers produced by ids.New(ids.Recording) (no path separators).
func validID(id string) bool {
	if !strings.HasPrefix(id, ids.Recording+"_") || len(id) > 80 || len(id) <= len(ids.Recording)+1 {
		return false
	}
	for _, c := range id {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_') {
			return false
		}
	}
	return true
}

// locate returns the directory of a recording.
func (s *Store) locate(ctx context.Context, id string) (string, error) {
	if !validID(id) {
		return "", ErrNotFound
	}
	if w := s.activeWriter(id); w != nil {
		return w.dir, nil
	}
	var rel string
	err := s.idx.QueryRowContext(ctx, `SELECT dir FROM recordings WHERE id=?`, id).Scan(&rel)
	if err == nil {
		dir := filepath.Join(s.dir, filepath.FromSlash(rel))
		if _, err := os.Stat(filepath.Join(dir, ManifestFile)); err == nil {
			return dir, nil
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return "", err
	}
	// Fallback: the index is derived data and may be missing rows.
	matches, _ := filepath.Glob(filepath.Join(s.dir, "[0-9][0-9][0-9][0-9]", "[0-9][0-9]", id))
	for _, m := range matches {
		if _, err := os.Stat(filepath.Join(m, ManifestFile)); err == nil {
			return m, nil
		}
	}
	return "", ErrNotFound
}

// manifest returns a snapshot of the manifest (live state for active recordings).
func (s *Store) manifest(ctx context.Context, id string) (*Manifest, string, error) {
	if w := s.activeWriter(id); w != nil {
		return w.snapshot(), w.dir, nil
	}
	dir, err := s.locate(ctx, id)
	if err != nil {
		return nil, "", err
	}
	m, err := ReadManifest(dir)
	if err != nil {
		return nil, "", err
	}
	if m.ID != id {
		return nil, "", fmt.Errorf("recording: manifest id %q does not match %q", m.ID, id)
	}
	return m, dir, nil
}

// Info returns a summary of a recording.
func (s *Store) Info(ctx context.Context, id string) (*Info, error) {
	m, _, err := s.manifest(ctx, id)
	if err != nil {
		return nil, err
	}
	return &Info{
		ID: m.ID, SessionID: m.SessionID, Started: m.Started, Ended: m.Ended,
		Bytes: m.Cast.Bytes, Chunks: len(m.Cast.Chunks) + len(m.Events.Chunks),
		Duration: m.Duration, Head: m.Cast.Head, Sealed: m.Sealed,
	}, nil
}

// Open returns the asciicast v2 stream (decompressed, concatenated completed chunks). Each chunk
// is checked against its manifest hash while streaming; a mismatch surfaces as a read error.
func (s *Store) Open(ctx context.Context, id string) (io.ReadCloser, error) {
	m, dir, err := s.manifest(ctx, id)
	if err != nil {
		return nil, err
	}
	if m.Mode == core.RecordMetadata {
		return nil, ErrNoContent
	}
	return newChunkReader(dir, m.Cast.Chunks)
}

// Events returns the event side track (events.jsonl, decompressed, concatenated).
func (s *Store) Events(ctx context.Context, id string) (io.ReadCloser, error) {
	m, dir, err := s.manifest(ctx, id)
	if err != nil {
		return nil, err
	}
	return newChunkReader(dir, m.Events.Chunks)
}

// Verify recomputes both chunk chains of a recording and compares the result with the
// recording.sealed event in the audit chain (head, events head, chunk counts and sizes). The
// manifest is not authenticated and is never trusted for the result: a recording without a
// matching recording.sealed event is not OK (StatusPartial if the completed chunks match the latest
// recording.checkpoint, e.g. while it is running, StatusUnverified without any anchor).
func (s *Store) Verify(ctx context.Context, id string) (*VerifyResult, error) {
	var res *VerifyResult
	var m *Manifest
	if w := s.activeWriter(id); w != nil {
		m = w.snapshot()
		res = verify(w.dir, m)
	} else {
		dir, err := s.locate(ctx, id)
		if err != nil {
			return nil, err
		}
		if res, m, err = VerifyDir(dir); err != nil {
			return nil, err
		}
	}
	res.OK = res.Status == StatusUnanchored
	if s.anchors == nil {
		if res.OK {
			res.OK, res.Status, res.Error = false, StatusUnverified, "no audit log to look up the recording's anchors"
		} else {
			res.Status = StatusFailed
		}
		return res, nil
	}
	evs, err := s.anchors.RecordingAnchors(ctx, id)
	if err != nil {
		if res.OK {
			res.OK, res.Status, res.Error = false, StatusUnverified, err.Error()
		} else {
			res.Status = StatusFailed
		}
		return res, nil
	}
	anchors := make([]Anchor, 0, len(evs))
	for _, e := range evs {
		if a, ok := AnchorFromEvent(e); ok {
			anchors = append(anchors, a)
		}
	}
	checkAnchors(res, m, anchors)
	return res, nil
}

// Prune deletes recordings that are not running and ended (or, if never sealed, started)
// before olderThan, together with their index rows. It returns the number deleted.
func (s *Store) Prune(ctx context.Context, olderThan time.Time) (int, error) {
	var victims []string
	err := Walk(s.dir, func(dir string, m *Manifest, err error) error {
		if err != nil {
			s.log.Warn("recording: skipping unreadable manifest during prune", "dir", dir, "err", err)
			return nil
		}
		if s.activeWriter(m.ID) != nil {
			return nil
		}
		ref := m.Started
		if m.Ended != nil {
			ref = *m.Ended
		}
		if ref.Before(olderThan) {
			victims = append(victims, dir)
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	n := 0
	for _, dir := range victims {
		if err := ctx.Err(); err != nil {
			return n, err
		}
		id := filepath.Base(dir)
		if err := os.RemoveAll(dir); err != nil {
			return n, fmt.Errorf("recording: prune %s: %w", id, err)
		}
		if err := s.unindex(ctx, id); err != nil {
			return n, err
		}
		n++
		// Remove empty month/year directories; errors (not empty) are expected.
		month := filepath.Dir(dir)
		if os.Remove(month) == nil {
			os.Remove(filepath.Dir(month))
		}
	}
	return n, nil
}
