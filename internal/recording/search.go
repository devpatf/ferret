package recording

import (
	"context"
	"database/sql"
	"fmt"
	"strings"

	"github.com/devpatf/ferret/internal/store"
)

// The search index (index.db) is derived data: it can be deleted and is never part of the
// integrity proof. Index failures are logged but do not fail a session.

const (
	maxLineLen     = 1024 // index text pieces are cut at this length
	maxPendingRows = 256  // rows buffered per recording before an index write
	maxQueryTerms  = 16
	defaultLimit   = 50
	maxLimit       = 500
)

const indexSchema = `
CREATE TABLE IF NOT EXISTS recordings (
	id         TEXT PRIMARY KEY,
	session_id TEXT NOT NULL,
	dir        TEXT NOT NULL,
	started    TEXT NOT NULL,
	ended      TEXT,
	sealed     INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS recordings_session ON recordings(session_id);
CREATE TABLE IF NOT EXISTS lines (
	id           INTEGER PRIMARY KEY,
	recording_id TEXT NOT NULL,
	t_offset     REAL NOT NULL,
	text         TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS lines_recording ON lines(recording_id);
CREATE VIRTUAL TABLE IF NOT EXISTS lines_fts USING fts5(text, content='lines', content_rowid='id', tokenize='unicode61');
CREATE TRIGGER IF NOT EXISTS lines_ai AFTER INSERT ON lines BEGIN
	INSERT INTO lines_fts(rowid, text) VALUES (new.id, new.text);
END;
CREATE TRIGGER IF NOT EXISTS lines_ad AFTER DELETE ON lines BEGIN
	INSERT INTO lines_fts(lines_fts, rowid, text) VALUES ('delete', old.id, old.text);
END;
`

func openIndex(path string) (*sql.DB, error) {
	db, err := store.Open(path)
	if err != nil {
		return nil, fmt.Errorf("recording: index: %w", err)
	}
	if _, err := db.Exec(indexSchema); err != nil {
		db.Close()
		return nil, fmt.Errorf("recording: index schema (FTS5 required): %w", err)
	}
	return db, nil
}

type indexRow struct {
	offset float64
	text   string
}

// lineIndexer turns terminal output into ANSI-stripped text lines with their start offset.
type lineIndexer struct {
	st        stripper
	line      []byte
	lineStart float64
	pending   []indexRow
}

func (x *lineIndexer) feed(rel float64, p []byte) {
	for _, b := range x.st.strip(p) {
		if b == '\n' {
			x.endLine()
			continue
		}
		if len(x.line) == 0 {
			x.lineStart = rel
		}
		x.line = append(x.line, b)
		if len(x.line) >= maxLineLen {
			x.endLine()
		}
	}
}

func (x *lineIndexer) endLine() {
	s := strings.TrimSpace(strings.ToValidUTF8(string(x.line), "�"))
	x.line = x.line[:0]
	if s != "" {
		x.pending = append(x.pending, indexRow{offset: x.lineStart, text: s})
	}
}

// flush writes pending rows. Called with the writer's mutex held.
func (x *lineIndexer) flush(s *Store, id string) {
	if len(x.pending) == 0 {
		return
	}
	rows := x.pending
	x.pending = nil
	if err := s.insertRows(id, rows); err != nil {
		s.log.Warn("recording: search index write failed", "recording", id, "err", err)
	}
}

func (x *lineIndexer) close(s *Store, id string) {
	x.endLine()
	x.flush(s, id)
}

func (s *Store) insertRows(id string, rows []indexRow) error {
	tx, err := s.idx.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	stmt, err := tx.Prepare(`INSERT INTO lines(recording_id, t_offset, text) VALUES(?,?,?)`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, r := range rows {
		if _, err := stmt.Exec(id, r.offset, r.text); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) unindex(ctx context.Context, id string) error {
	tx, err := s.idx.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM lines WHERE recording_id=?`, id); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM recordings WHERE id=?`, id); err != nil {
		return err
	}
	return tx.Commit()
}

// ftsQuery turns free text into an FTS5 query: every whitespace separated term becomes a quoted
// string (implicit AND), so user input can never inject FTS5 syntax.
func ftsQuery(q string) string {
	terms := strings.Fields(q)
	if len(terms) > maxQueryTerms {
		terms = terms[:maxQueryTerms]
	}
	for i, t := range terms {
		terms[i] = `"` + strings.ReplaceAll(t, `"`, `""`) + `"`
	}
	return strings.Join(terms, " ")
}

// Search finds output lines containing all terms of q (case-insensitive, token based).
func (s *Store) Search(ctx context.Context, q string, limit int) ([]SearchHit, error) {
	fq := ftsQuery(q)
	if fq == "" {
		return nil, nil
	}
	if limit <= 0 {
		limit = defaultLimit
	}
	if limit > maxLimit {
		limit = maxLimit
	}
	rows, err := s.idx.QueryContext(ctx, `
		SELECT l.recording_id, COALESCE(r.session_id, ''), l.t_offset,
		       snippet(lines_fts, 0, '', '', '…', 12)
		FROM lines_fts
		JOIN lines l ON l.id = lines_fts.rowid
		LEFT JOIN recordings r ON r.id = l.recording_id
		WHERE lines_fts MATCH ?
		ORDER BY rank, l.id
		LIMIT ?`, fq, limit)
	if err != nil {
		return nil, fmt.Errorf("recording: search: %w", err)
	}
	defer rows.Close()
	var out []SearchHit
	for rows.Next() {
		var h SearchHit
		if err := rows.Scan(&h.RecordingID, &h.SessionID, &h.Offset, &h.Snippet); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// stripper removes ANSI/VT escape sequences and control characters from a byte stream. Its state
// persists across calls so sequences split between writes are handled. '\n' is kept, '\t'
// becomes a space, everything else below 0x20 (and DEL) is dropped.
type stripper struct{ state uint8 }

const (
	stGround uint8 = iota
	stEsc
	stEscInter
	stCSI
	stString    // OSC, DCS, SOS, PM, APC: terminated by BEL or ST (ESC \)
	stStringEsc // ESC seen inside a string
)

func (s *stripper) strip(p []byte) []byte {
	out := make([]byte, 0, len(p))
	for _, b := range p {
		switch s.state {
		case stGround:
			switch {
			case b == 0x1b:
				s.state = stEsc
			case b == '\n':
				out = append(out, '\n')
			case b == '\t':
				out = append(out, ' ')
			case b < 0x20 || b == 0x7f:
				// drop
			default:
				out = append(out, b)
			}
		case stEsc:
			switch {
			case b == '[':
				s.state = stCSI
			case b == ']' || b == 'P' || b == 'X' || b == '^' || b == '_':
				s.state = stString
			case b >= 0x20 && b <= 0x2f:
				s.state = stEscInter
			default:
				s.state = stGround
			}
		case stEscInter:
			if b < 0x20 || b > 0x2f {
				s.state = stGround
			}
		case stCSI:
			if b >= 0x40 && b <= 0x7e {
				s.state = stGround
			} else if b == 0x1b {
				s.state = stEsc
			}
		case stString:
			if b == 0x07 {
				s.state = stGround
			} else if b == 0x1b {
				s.state = stStringEsc
			}
		case stStringEsc:
			if b == '\\' {
				s.state = stGround
			} else {
				s.state = stString
			}
		}
	}
	return out
}
