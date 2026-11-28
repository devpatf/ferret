package audit

import (
	"bufio"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

// dbSource reads the chain from an audit.db.
type dbSource struct{ db *sql.DB }

func (s *dbSource) meta(ctx context.Context) (metaInfo, error) {
	m, err := readMeta(ctx, s.db)
	if err != nil {
		return metaInfo{}, err
	}
	return metaFromMap(m), nil
}

func metaFromMap(m map[string]string) metaInfo {
	start, _ := strconv.ParseInt(m["seal_start"], 10, 64)
	secs, _ := strconv.ParseInt(m["epoch_seconds"], 10, 64)
	return metaInfo{SealFingerprint: m["seal_fingerprint"], SealStart: start, EpochSeconds: secs}
}

func (s *dbSource) keys(ctx context.Context) ([]keyRecord, error) {
	return loadKeys(ctx, s.db)
}

func loadKeys(ctx context.Context, db *sql.DB) ([]keyRecord, error) {
	rows, err := db.QueryContext(ctx, `SELECT key_id,public,created_at,prev_key_id,endorsement,statement,event_seq FROM signing_keys ORDER BY event_seq`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []keyRecord
	for rows.Next() {
		var k keyRecord
		if err := rows.Scan(&k.KeyID, &k.Public, &k.CreatedAt, &k.PrevKeyID, &k.Endorsement, &k.Statement, &k.EventSeq); err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

func (s *dbSource) events(ctx context.Context, after int64) iter.Seq2[rawEvent, error] {
	return func(yield func(rawEvent, error) bool) {
		rows, err := s.db.QueryContext(ctx, `SELECT seq, body FROM events WHERE seq > ? ORDER BY seq`, after)
		if err != nil {
			yield(rawEvent{}, err)
			return
		}
		defer rows.Close()
		for rows.Next() {
			var re rawEvent
			var body string
			if err := rows.Scan(&re.rowSeq, &body); err != nil {
				yield(rawEvent{}, err)
				return
			}
			re.body = []byte(body)
			if !yield(re, nil) {
				return
			}
		}
		if err := rows.Err(); err != nil {
			yield(rawEvent{}, err)
		}
	}
}

func (s *dbSource) checkpoints(ctx context.Context, from int64) iter.Seq2[*checkpointRecord, error] {
	return func(yield func(*checkpointRecord, error) bool) {
		rows, err := s.db.QueryContext(ctx, `SELECT `+cpCols+` FROM checkpoints WHERE seq >= ? ORDER BY seq`, from)
		if err != nil {
			yield(nil, err)
			return
		}
		defer rows.Close()
		for rows.Next() {
			c, err := scanCheckpoint(rows)
			if !yield(c, err) || err != nil {
				return
			}
		}
		if err := rows.Err(); err != nil {
			yield(nil, err)
		}
	}
}

func (s *dbSource) retentionUnlocked(ctx context.Context) (bool, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM retention_unlock`).Scan(&n)
	return n > 0, err
}

// dirSource reads an extracted export bundle (docs/audit-format.md §7).
type dirSource struct {
	dir      string
	manifest *BundleManifest
}

func (s *dirSource) meta(context.Context) (metaInfo, error) {
	m := s.manifest.Seal
	return metaInfo{SealFingerprint: m.Fingerprint, SealStart: m.Start, EpochSeconds: m.EpochSeconds}, nil
}

func (s *dirSource) keys(context.Context) ([]keyRecord, error) {
	b, err := os.ReadFile(filepath.Join(s.dir, bundleKeys))
	if err != nil {
		return nil, err
	}
	var out []keyRecord
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, fmt.Errorf("%s: %w", bundleKeys, err)
	}
	return out, nil
}

func jsonLines(path string) iter.Seq2[[]byte, error] {
	return func(yield func([]byte, error) bool) {
		f, err := os.Open(path)
		if err != nil {
			yield(nil, err)
			return
		}
		defer f.Close()
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64<<10), 4*maxEventBytes)
		for sc.Scan() {
			line := sc.Bytes()
			if len(line) == 0 {
				continue
			}
			if !yield(append([]byte(nil), line...), nil) {
				return
			}
		}
		if err := sc.Err(); err != nil {
			yield(nil, fmt.Errorf("%s: %w", filepath.Base(path), err))
		}
	}
}

func (s *dirSource) events(_ context.Context, after int64) iter.Seq2[rawEvent, error] {
	return func(yield func(rawEvent, error) bool) {
		for line, err := range jsonLines(filepath.Join(s.dir, bundleEvents)) {
			if err != nil {
				yield(rawEvent{}, err)
				return
			}
			if after > 0 {
				var x struct {
					Seq int64 `json:"seq"`
				}
				if json.Unmarshal(line, &x) == nil && x.Seq <= after {
					continue
				}
			}
			if !yield(rawEvent{body: line}, nil) {
				return
			}
		}
	}
}

func (s *dirSource) checkpoints(_ context.Context, from int64) iter.Seq2[*checkpointRecord, error] {
	return func(yield func(*checkpointRecord, error) bool) {
		last := int64(-1)
		for line, err := range jsonLines(filepath.Join(s.dir, bundleCheckpoints)) {
			if err != nil {
				yield(nil, err)
				return
			}
			var c checkpointRecord
			if err := json.Unmarshal(line, &c); err != nil {
				yield(nil, fmt.Errorf("%s: %w", bundleCheckpoints, err))
				return
			}
			if c.Seq <= last {
				yield(nil, errors.New("checkpoints.jsonl is not sorted by seq"))
				return
			}
			last = c.Seq
			if c.Seq < from {
				continue
			}
			if !yield(&c, nil) {
				return
			}
		}
	}
}

// Verify checks the local chain: hashes, links, sequence, checkpoint signatures and key
// endorsements (not seals: the server only knows the current epoch key). Incremental verification
// starts after the last verified position; full verification starts at the oldest retained event.
// The result is recorded as audit.verify.result; a failure sets the Broken flag and alerts.
func (l *Log) Verify(ctx context.Context, full bool) (*VerifyResult, error) {
	start := l.now()
	var after *ChainPos
	if !full {
		m, err := readMeta(ctx, l.db)
		if err != nil {
			return nil, err
		}
		if seq, _ := strconv.ParseInt(m["verified_seq"], 10, 64); seq > 0 && m["verified_hash"] != "" {
			after = &ChainPos{Seq: seq, Hash: m["verified_hash"]}
		}
	}
	rep, err := verifyChain(ctx, &dbSource{db: l.db}, VerifyOptions{After: after, MaxFindings: 20})
	if err != nil {
		return nil, err
	}
	res := &VerifyResult{OK: rep.OK, Full: full || after == nil, From: rep.FirstSeq, To: rep.LastSeq, Checked: rep.Events,
		At: start.UTC(), Took: time.Since(start)}
	if after != nil && rep.Events == 0 {
		res.From, res.To = after.Seq, after.Seq
	}
	if f := rep.FirstError(); f != nil {
		res.Error, res.BrokenAt = f.String(), f.Seq
	}
	kv := map[string]string{}
	if rep.OK && rep.Events > 0 {
		kv["verified_seq"], kv["verified_hash"] = strconv.FormatInt(rep.Head.Seq, 10), rep.Head.Hash
	}
	l.stMu.Lock()
	switch {
	case !rep.OK:
		l.broken = true
	case res.Full:
		l.broken = false
	}
	broken := l.broken
	l.lastVerify = res
	l.stMu.Unlock()
	kv["broken"] = map[bool]string{true: "1", false: "0"}[broken]
	if b, err := json.Marshal(res); err == nil {
		kv["last_verify"] = string(b)
	}
	if err := writeMeta(ctx, l.db, kv); err != nil {
		return res, err
	}
	sev, outcome := SevInfo, OutcomeSuccess
	if !rep.OK {
		sev, outcome = SevCritical, OutcomeFailure
		l.log.Error("audit chain verification failed", "error", res.Error, "broken_at", res.BrokenAt)
		l.alert(ctx, SevCritical, "Audit chain verification failed", res.Error)
	}
	data := map[string]any{"ok": res.OK, "full": res.Full, "from": res.From, "to": res.To, "checked": res.Checked,
		"took_ms": res.Took.Milliseconds()}
	if res.Error != "" {
		data["error"], data["broken_at"] = res.Error, res.BrokenAt
	}
	if _, err := l.Emit(ctx, Event{Type: TAuditVerify, Severity: sev, Actor: systemActor(), Outcome: outcome, Data: data}); err != nil {
		return res, err
	}
	return res, nil
}

// OpenReadOnly opens an audit.db for offline inspection without modifying it.
func OpenReadOnly(path string) (*sql.DB, error) {
	if _, err := os.Stat(path); err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", "file:"+path+"?mode=ro&_pragma=busy_timeout(10000)&_pragma=query_only(1)")
	if err != nil {
		return nil, err
	}
	if err := db.Ping(); err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}

// SeqRange returns the lowest and highest event seq of an audit.db (read-only; 0, 0 if empty).
func SeqRange(ctx context.Context, path string) (first, last int64, err error) {
	db, err := OpenReadOnly(path)
	if err != nil {
		return 0, 0, err
	}
	defer db.Close()
	var a, b sql.NullInt64
	err = db.QueryRowContext(ctx, `SELECT min(seq), max(seq) FROM events`).Scan(&a, &b)
	return a.Int64, b.Int64, err
}

// VerifyDB verifies an audit.db file offline (read-only).
func VerifyDB(ctx context.Context, path string, opts VerifyOptions) (*Report, error) {
	db, err := OpenReadOnly(path)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	return verifyChain(ctx, &dbSource{db: db}, opts)
}

// VerifyBundleDir verifies an extracted export bundle.
func VerifyBundleDir(ctx context.Context, dir string, opts VerifyOptions) (*Report, *BundleManifest, error) {
	m, err := readBundleManifest(dir)
	if err != nil {
		return nil, nil, err
	}
	// A range export starts wherever the requested range begins; its prefix is out of scope.
	if m.From != nil || m.To != nil {
		opts.RangeStart = true
	}
	// Compare with external copies only within the bundle: a limited end is expected, and data
	// written after the export is no evidence of truncation.
	opts.RangeEnd = m.To != nil
	opts.SnapshotAt = m.Created
	rep, err := verifyChain(ctx, &dirSource{dir: dir, manifest: m}, opts)
	return rep, m, err
}
