package audit

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"

	"github.com/devpatf/ferret/internal/store"
)

// PruneResult describes one retention run.
type PruneResult struct {
	FromSeq, ToSeq int64
	Days           []string
	Deleted        int64
}

func (l *Log) auditDays(ctx context.Context) int {
	days := defaultAuditDays
	var v int
	if err := l.o.Settings.GetSetting(ctx, SettingAuditDays, &v); err == nil {
		days = v
	} else if !errors.Is(err, store.ErrNotFound) {
		l.log.Warn("read retention setting", "err", err)
	}
	return days
}

// Prune removes whole day segments older than retention.audit_days (setting) that are sealed by a
// checkpoint covering their last event and that every enabled sink has received. It records
// audit.retention.pruned first. Checkpoints are never removed. Returns nil if nothing was pruned.
func (l *Log) Prune(ctx context.Context) (*PruneResult, error) {
	days := l.auditDays(ctx)
	if days <= 0 {
		return nil, nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return nil, ErrClosed
	}
	now := l.now().UTC()
	cutoff := dayOf(now.AddDate(0, 0, -days))
	// Candidate days (oldest first) with their last seq and whether a checkpoint seals them.
	rows, err := l.db.QueryContext(ctx, `SELECT day, min(seq), max(seq) FROM events WHERE day < ? GROUP BY day ORDER BY day`, cutoff)
	if err != nil {
		return nil, err
	}
	type seg struct {
		day         string
		first, last int64
		sealed      bool
	}
	var segs []seg
	for rows.Next() {
		var s seg
		if err := rows.Scan(&s.day, &s.first, &s.last); err != nil {
			rows.Close()
			return nil, err
		}
		segs = append(segs, s)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range segs {
		var n int
		if err := l.db.QueryRowContext(ctx, `SELECT count(*) FROM checkpoints WHERE seq=?`, segs[i].last).Scan(&n); err != nil {
			return nil, err
		}
		segs[i].sealed = n > 0
	}
	limit := l.minSinkCursor() // -1: no sinks
	boundary := int64(-1)
	var pruneDays []string
	for i, s := range segs {
		if !s.sealed || s.last >= l.head.Seq || (limit >= 0 && s.last > limit) {
			continue
		}
		boundary = s.last
		pruneDays = pruneDays[:0]
		for _, p := range segs[:i+1] {
			pruneDays = append(pruneDays, p.day)
		}
	}
	if boundary < 0 {
		return nil, nil
	}
	first := segs[0].first
	var lastHash string
	if err := l.db.QueryRowContext(ctx, `SELECT hash FROM events WHERE seq=?`, boundary).Scan(&lastHash); err != nil {
		return nil, err
	}
	if _, err := l.emitLocked(ctx, Event{
		Type: TAuditPruned, Severity: SevNotice, Actor: systemActor(), Outcome: OutcomeSuccess,
		Data: map[string]any{"from_seq": first, "to_seq": boundary, "last_hash": lastHash, "checkpoint_seq": boundary,
			"first_day": pruneDays[0], "last_day": pruneDays[len(pruneDays)-1], "retention_days": days},
	}, nil); err != nil {
		return nil, err
	}
	n, err := l.deleteRange(ctx, boundary)
	if err != nil {
		return nil, fmt.Errorf("audit: retention: %w", err)
	}
	// An incremental verification anchored inside the pruned range would see a gap.
	m, err := readMeta(ctx, l.db)
	if err == nil {
		if v, _ := strconv.ParseInt(m["verified_seq"], 10, 64); v > 0 && v <= boundary {
			_ = writeMeta(ctx, l.db, map[string]string{"verified_seq": "0", "verified_hash": ""})
		}
	}
	l.log.Info("audit retention pruned", "from_seq", first, "to_seq", boundary, "events", n)
	return &PruneResult{FromSeq: first, ToSeq: boundary, Days: append([]string(nil), pruneDays...), Deleted: n}, nil
}

// deleteRange deletes events with seq <= boundary inside the retention transaction (the only path
// the triggers permit).
func (l *Log) deleteRange(ctx context.Context, boundary int64) (int64, error) {
	tx, err := l.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `INSERT INTO retention_unlock(id) VALUES(1)`); err != nil {
		return 0, err
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM events WHERE seq <= ?`, boundary)
	if err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM retention_unlock`); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// oldestSeq returns the lowest retained seq (0 if empty).
func (l *Log) oldestSeq(ctx context.Context) (int64, error) {
	var s sql.NullInt64
	err := l.db.QueryRowContext(ctx, `SELECT min(seq) FROM events`).Scan(&s)
	return s.Int64, err
}
