package audit

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// Query returns events matching f, newest first. nextCursor is empty on the last page.
func (l *Log) Query(ctx context.Context, f Filter) ([]Event, string, error) {
	limit := clampLimit(f.Limit)
	var where []string
	var args []any
	if f.Cursor != "" {
		c, err := strconv.ParseInt(f.Cursor, 10, 64)
		if err != nil || c <= 0 {
			return nil, "", errors.New("audit: invalid cursor")
		}
		where, args = append(where, "seq < ?"), append(args, c)
	}
	if len(f.Types) > 0 {
		var ors []string
		for _, t := range f.Types {
			if strings.HasSuffix(t, ".*") { // prefix match, e.g. "auth.*"
				ors, args = append(ors, "type LIKE ? ESCAPE '\\'"), append(args, likeEscape(strings.TrimSuffix(t, "*"))+"%")
			} else {
				ors, args = append(ors, "type = ?"), append(args, t)
			}
		}
		where = append(where, "("+strings.Join(ors, " OR ")+")")
	}
	if f.Actor != "" {
		where, args = append(where, "(actor_id = ? OR actor_name = ?)"), append(args, f.Actor, f.Actor)
	}
	if f.Target != "" {
		where, args = append(where, "(subj_id = ? OR subj_name = ?)"), append(args, f.Target, f.Target)
	}
	if f.Session != "" {
		where, args = append(where, "session = ?"), append(args, f.Session)
	}
	if f.Severity != "" {
		where, args = append(where, "severity = ?"), append(args, f.Severity)
	}
	if f.Outcome != "" {
		where, args = append(where, "outcome = ?"), append(args, f.Outcome)
	}
	if !f.From.IsZero() {
		where, args = append(where, "ts >= ?"), append(args, f.From.UTC().Format(timeFormat))
	}
	if !f.To.IsZero() {
		where, args = append(where, "ts <= ?"), append(args, f.To.UTC().Format(timeFormat))
	}
	if q := strings.TrimSpace(f.Q); q != "" {
		if len(q) > 200 {
			return nil, "", errors.New("audit: search text too long")
		}
		where, args = append(where, "instr(lower(body), lower(?)) > 0"), append(args, q)
	}
	sqlq := `SELECT body FROM events`
	if len(where) > 0 {
		sqlq += " WHERE " + strings.Join(where, " AND ")
	}
	sqlq += " ORDER BY seq DESC LIMIT ?"
	args = append(args, limit+1)
	rows, err := l.db.QueryContext(ctx, sqlq, args...)
	if err != nil {
		return nil, "", err
	}
	defer rows.Close()
	out := make([]Event, 0, limit)
	for rows.Next() {
		var body string
		if err := rows.Scan(&body); err != nil {
			return nil, "", err
		}
		var e Event
		if err := json.Unmarshal([]byte(body), &e); err != nil {
			return nil, "", fmt.Errorf("audit: decode event: %w", err)
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, "", err
	}
	next := ""
	if len(out) > limit {
		out = out[:limit]
		next = strconv.FormatInt(out[len(out)-1].Seq, 10)
	}
	return out, next, nil
}

func likeEscape(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return r.Replace(s)
}

// Get returns the event with sequence number seq (ErrNotFound if unknown or pruned).
func (l *Log) Get(ctx context.Context, seq int64) (*Event, error) {
	var body string
	err := l.db.QueryRowContext(ctx, `SELECT body FROM events WHERE seq=?`, seq).Scan(&body)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	var e Event
	if err := json.Unmarshal([]byte(body), &e); err != nil {
		return nil, err
	}
	return &e, nil
}

// CoveringCheckpoint returns the first checkpoint with seq >= the given seq (nil if none yet).
func (l *Log) CoveringCheckpoint(ctx context.Context, seq int64) (*Checkpoint, error) {
	c, err := scanCheckpoint(l.db.QueryRowContext(ctx, `SELECT `+cpCols+` FROM checkpoints WHERE seq >= ? ORDER BY seq LIMIT 1`, seq))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	cursors, err := l.sinkCursors(ctx)
	if err != nil {
		return nil, err
	}
	cp := c.public(deliveredMap(cursors, c.EventSeq))
	return &cp, nil
}

// Status summarises the integrity state for the integrity page.
func (l *Log) Status(ctx context.Context) (*IntegrityStatus, error) {
	l.mu.Lock()
	st := &IntegrityStatus{Head: l.head, SealEpoch: l.seal.epoch, NextEpochAt: l.seal.nextEpochAt(), SealFingerprint: l.seal.fingerprint}
	if l.signer != nil {
		st.SigningKey = base64.StdEncoding.EncodeToString(l.signer.pub)
	}
	l.mu.Unlock()
	cp, err := l.lastCheckpoint(ctx)
	if err != nil {
		return nil, err
	}
	st.LastCheckpoint = cp
	if err := l.db.QueryRowContext(ctx, `SELECT count(*) FROM events`).Scan(&st.EventsTotal); err != nil {
		return nil, err
	}
	if st.OldestSeq, err = l.oldestSeq(ctx); err != nil {
		return nil, err
	}
	if st.Sinks, err = l.Sinks(ctx); err != nil {
		return nil, err
	}
	st.DeliveryHealthy = l.DeliveryHealthy()
	l.stMu.Lock()
	st.Broken = l.broken
	if l.lastVerify != nil {
		v := *l.lastVerify
		st.LastVerify = &v
	}
	l.stMu.Unlock()
	return st, nil
}
