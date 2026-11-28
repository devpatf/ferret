package audit

import (
	"archive/tar"
	"bufio"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Bundle layout (docs/audit-format.md §7).
const (
	BundleFormat      = "ferret-audit-bundle/v1"
	bundleManifest    = "manifest.json"
	bundleKeys        = "keys.json"
	bundleCheckpoints = "checkpoints.jsonl"
	bundleEvents      = "events.jsonl"
	bundleRecordings  = "recordings"
	maxBundleFile     = 64 << 30 // sanity limit per tar entry when extracting
)

// BundleManifest is manifest.json of an export bundle.
type BundleManifest struct {
	Format            string     `json:"format"`
	Created           time.Time  `json:"created"`
	From              *time.Time `json:"from,omitempty"`
	To                *time.Time `json:"to,omitempty"`
	FirstSeq          int64      `json:"first_seq"`
	LastSeq           int64      `json:"last_seq"`
	Events            int64      `json:"events"`
	Checkpoints       int64      `json:"checkpoints"`
	Head              ChainPos   `json:"head"` // head of the chain at export time
	Seal              BundleSeal `json:"seal"`
	IncludeRecordings bool       `json:"include_recordings"`
	Recordings        []string   `json:"recordings"`
	// RecordingsMissing lists the recordings of the range that were not on the bastion at export
	// time (pruned, deleted or never written); they are not in the bundle.
	RecordingsMissing []string `json:"recordings_missing,omitempty"`
}

// BundleSeal carries the public seal parameters.
type BundleSeal struct {
	Fingerprint  string `json:"fingerprint"`
	Start        int64  `json:"start"`
	EpochSeconds int64  `json:"epoch_seconds"`
}

// Export writes a tar bundle of the events between o.From and o.To, widened to checkpoint
// boundaries so that the bundle can be verified on its own. It records audit.exported first (with
// the actor from ContextWithActor).
func (l *Log) Export(ctx context.Context, o ExportOptions, w io.Writer) error {
	first, last, err := exportRange(ctx, l.db, o)
	if err != nil {
		return err
	}
	data := map[string]any{"first_seq": first, "last_seq": last, "include_recordings": o.IncludeRecordings}
	if !o.From.IsZero() {
		data["from"] = o.From.UTC().Format(time.RFC3339)
	}
	if !o.To.IsZero() {
		data["to"] = o.To.UTC().Format(time.RFC3339)
	}
	if _, err := l.Emit(ctx, Event{Type: TAuditExported, Severity: SevNotice, Actor: actorFrom(ctx), Outcome: OutcomeSuccess, Data: data}); err != nil {
		return err
	}
	return exportDB(ctx, l.db, o, w)
}

// ExportDB writes a bundle from an audit.db opened read-only (offline export, no event is
// recorded).
func ExportDB(ctx context.Context, dbPath string, o ExportOptions, w io.Writer) error {
	db, err := OpenReadOnly(dbPath)
	if err != nil {
		return err
	}
	defer db.Close()
	return exportDB(ctx, db, o, w)
}

// exportRange maps the time range to a seq range [first,last] whose start follows a checkpoint
// (or is the oldest event) and whose end is covered by a checkpoint if one exists.
func exportRange(ctx context.Context, db *sql.DB, o ExportOptions) (int64, int64, error) {
	var minSeq, maxSeq sql.NullInt64
	if err := db.QueryRowContext(ctx, `SELECT min(seq), max(seq) FROM events`).Scan(&minSeq, &maxSeq); err != nil {
		return 0, 0, err
	}
	if !minSeq.Valid {
		return 0, 0, errors.New("audit: no events to export")
	}
	first, last := minSeq.Int64, maxSeq.Int64
	if !o.From.IsZero() {
		var s sql.NullInt64
		if err := db.QueryRowContext(ctx, `SELECT min(seq) FROM events WHERE ts >= ?`, o.From.UTC().Format(timeFormat)).Scan(&s); err != nil {
			return 0, 0, err
		}
		if !s.Valid {
			return 0, 0, errors.New("audit: no events in the requested range")
		}
		first = s.Int64
	}
	if !o.To.IsZero() {
		var s sql.NullInt64
		if err := db.QueryRowContext(ctx, `SELECT max(seq) FROM events WHERE ts <= ?`, o.To.UTC().Format(timeFormat)).Scan(&s); err != nil {
			return 0, 0, err
		}
		if !s.Valid || s.Int64 < first {
			return 0, 0, errors.New("audit: no events in the requested range")
		}
		last = s.Int64
	}
	// Widen the start to just after a checkpoint (or the oldest retained event).
	if first > minSeq.Int64 {
		var cp sql.NullInt64
		if err := db.QueryRowContext(ctx, `SELECT max(seq) FROM checkpoints WHERE seq < ? AND seq >= ?`, first, minSeq.Int64-1).Scan(&cp); err != nil {
			return 0, 0, err
		}
		if cp.Valid {
			first = cp.Int64 + 1
		} else {
			first = minSeq.Int64
		}
	}
	// Widen the end to the next checkpoint.
	var cp sql.NullInt64
	if err := db.QueryRowContext(ctx, `SELECT min(seq) FROM checkpoints WHERE seq >= ?`, last).Scan(&cp); err != nil {
		return 0, 0, err
	}
	if cp.Valid && cp.Int64 <= maxSeq.Int64 {
		last = cp.Int64
	}
	return first, last, nil
}

func exportDB(ctx context.Context, db *sql.DB, o ExportOptions, w io.Writer) error {
	first, last, err := exportRange(ctx, db, o)
	if err != nil {
		return err
	}
	meta, err := readMeta(ctx, db)
	if err != nil {
		return err
	}
	mi := metaFromMap(meta)
	tmp, err := os.MkdirTemp("", "ferret-export-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)

	// events.jsonl (spooled to disk: tar needs sizes up front, memory stays bounded)
	recIDs := map[string]bool{}
	var head ChainPos
	nEvents, err := spool(filepath.Join(tmp, bundleEvents), func(bw *bufio.Writer) (int64, error) {
		rows, err := db.QueryContext(ctx, `SELECT body, type, subj_id FROM events WHERE seq >= ? AND seq <= ? ORDER BY seq`, first, last)
		if err != nil {
			return 0, err
		}
		defer rows.Close()
		var n int64
		for rows.Next() {
			var body, typ, subj string
			if err := rows.Scan(&body, &typ, &subj); err != nil {
				return n, err
			}
			if strings.HasPrefix(typ, "recording.") && subj != "" && (typ == TRecSealed || typ == TRecCheckpoint) {
				recIDs[subj] = true
			}
			bw.WriteString(body)
			bw.WriteByte('\n')
			n++
		}
		return n, rows.Err()
	})
	if err != nil {
		return err
	}
	var hts string
	if err := db.QueryRowContext(ctx, `SELECT seq, hash, ts FROM events ORDER BY seq DESC LIMIT 1`).Scan(&head.Seq, &head.Hash, &hts); err != nil {
		return err
	}
	head.TS, _ = time.Parse(time.RFC3339Nano, hts)
	// checkpoints.jsonl: all checkpoints up to the end of the range (they are small and never
	// deleted; earlier ones anchor the start, later ones are not needed).
	nCP, err := spool(filepath.Join(tmp, bundleCheckpoints), func(bw *bufio.Writer) (int64, error) {
		rows, err := db.QueryContext(ctx, `SELECT `+cpCols+` FROM checkpoints WHERE seq <= ? ORDER BY seq`, last)
		if err != nil {
			return 0, err
		}
		defer rows.Close()
		var n int64
		enc := json.NewEncoder(bw)
		for rows.Next() {
			c, err := scanCheckpoint(rows)
			if err != nil {
				return n, err
			}
			if err := enc.Encode(c); err != nil {
				return n, err
			}
			n++
		}
		return n, rows.Err()
	})
	if err != nil {
		return err
	}
	keys, err := loadKeys(ctx, db)
	if err != nil {
		return err
	}
	if keys == nil {
		keys = []keyRecord{}
	}
	ids := make([]string, 0, len(recIDs))
	for id := range recIDs {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	m := BundleManifest{
		Format: BundleFormat, Created: time.Now().UTC(), FirstSeq: first, LastSeq: last, Events: nEvents,
		Checkpoints: nCP, Head: head, IncludeRecordings: o.IncludeRecordings, Recordings: ids,
		Seal: BundleSeal{Fingerprint: mi.SealFingerprint, Start: mi.SealStart, EpochSeconds: mi.EpochSeconds},
	}
	if !o.From.IsZero() {
		t := o.From.UTC()
		m.From = &t
	}
	if !o.To.IsZero() {
		t := o.To.UTC()
		m.To = &t
	}
	present := map[string]string{}
	for _, id := range ids {
		if o.RecordingsDir == "" {
			m.RecordingsMissing = append(m.RecordingsMissing, id)
			continue
		}
		rdir, err := findRecordingDir(o.RecordingsDir, id)
		if errors.Is(err, fs.ErrNotExist) {
			m.RecordingsMissing = append(m.RecordingsMissing, id)
			continue
		}
		if err != nil {
			return err
		}
		present[id] = rdir
	}
	tw := tar.NewWriter(w)
	mb, _ := json.MarshalIndent(m, "", "  ")
	if err := tarBytes(tw, bundleManifest, mb); err != nil {
		return err
	}
	kb, _ := json.MarshalIndent(keys, "", "  ")
	if err := tarBytes(tw, bundleKeys, kb); err != nil {
		return err
	}
	for _, name := range []string{bundleCheckpoints, bundleEvents} {
		if err := tarFile(tw, name, filepath.Join(tmp, name)); err != nil {
			return err
		}
	}
	for _, id := range ids {
		if err := ctx.Err(); err != nil {
			return err
		}
		if rdir, ok := present[id]; ok {
			if err := exportRecording(tw, rdir, id, o.IncludeRecordings); err != nil {
				return err
			}
		}
	}
	return tw.Close()
}

func spool(file string, fill func(*bufio.Writer) (int64, error)) (int64, error) {
	f, err := os.OpenFile(file, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	bw := bufio.NewWriterSize(f, 256<<10)
	n, err := fill(bw)
	if err != nil {
		return n, err
	}
	if err := bw.Flush(); err != nil {
		return n, err
	}
	return n, f.Close()
}

func tarBytes(tw *tar.Writer, name string, b []byte) error {
	if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(b)), ModTime: time.Now().UTC(), Typeflag: tar.TypeReg}); err != nil {
		return err
	}
	_, err := tw.Write(b)
	return err
}

func tarFile(tw *tar.Writer, name, file string) error {
	f, err := os.Open(file)
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: st.Size(), ModTime: st.ModTime().UTC(), Typeflag: tar.TypeReg}); err != nil {
		return err
	}
	_, err = io.Copy(tw, f)
	return err
}

// findRecordingDir locates <dir>/YYYY/MM/<id>.
func findRecordingDir(dir, id string) (string, error) {
	if !validRecordingID(id) {
		return "", fmt.Errorf("invalid recording id %q", id)
	}
	matches, err := filepath.Glob(filepath.Join(dir, "*", "*", id))
	if err != nil {
		return "", err
	}
	if len(matches) == 0 {
		return "", fs.ErrNotExist
	}
	return matches[0], nil
}

func validRecordingID(id string) bool {
	if id == "" || len(id) > 128 {
		return false
	}
	for _, r := range id {
		if !(r == '_' || r == '-' || r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z') {
			return false
		}
	}
	return true
}

func exportRecording(tw *tar.Writer, rdir, id string, all bool) error {
	entries, err := os.ReadDir(rdir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if !e.Type().IsRegular() || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		if !all && e.Name() != "manifest.json" {
			continue
		}
		if err := tarFile(tw, path.Join(bundleRecordings, id, e.Name()), filepath.Join(rdir, e.Name())); err != nil {
			return err
		}
	}
	return nil
}

// ExtractBundle unpacks a bundle from r into dir (which must exist and be empty). Only regular
// files with local, relative names are accepted.
func ExtractBundle(r io.Reader, dir string) error {
	tr := tar.NewReader(r)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("bundle: %w", err)
		}
		name := filepath.FromSlash(h.Name)
		if h.Typeflag == tar.TypeDir {
			continue
		}
		if h.Typeflag != tar.TypeReg || !filepath.IsLocal(name) || h.Size < 0 || h.Size > maxBundleFile {
			return fmt.Errorf("bundle: refusing entry %q", h.Name)
		}
		dst := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			return err
		}
		f, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return fmt.Errorf("bundle: %w", err)
		}
		if _, err := io.Copy(f, io.LimitReader(tr, h.Size)); err != nil {
			f.Close()
			return err
		}
		if err := f.Close(); err != nil {
			return err
		}
	}
	return nil
}

// ReadBundleManifest reads manifest.json of an extracted bundle.
func ReadBundleManifest(dir string) (*BundleManifest, error) { return readBundleManifest(dir) }

func readBundleManifest(dir string) (*BundleManifest, error) {
	b, err := os.ReadFile(filepath.Join(dir, bundleManifest))
	if err != nil {
		return nil, fmt.Errorf("bundle: %w", err)
	}
	var m BundleManifest
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("bundle manifest: %w", err)
	}
	if m.Format != BundleFormat {
		return nil, fmt.Errorf("bundle: unsupported format %q", m.Format)
	}
	return &m, nil
}
