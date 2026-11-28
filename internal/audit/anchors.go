package audit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
)

// ErrChainBroken is returned by RecordingAnchors while the last verification of the audit chain
// found a break: anchors read from a broken chain prove nothing.
var ErrChainBroken = errors.New("audit: the audit chain failed verification; its anchors cannot be trusted")

// RecordingAnchors returns the recording.checkpoint and recording.sealed events of a recording,
// oldest first (contracts §4.2; used by recording.Store.Verify). Each event's hash is recomputed
// from its stored content; the chain as a whole is covered by the background verification.
func (l *Log) RecordingAnchors(ctx context.Context, recordingID string) ([]Event, error) {
	l.stMu.Lock()
	broken := l.broken
	l.stMu.Unlock()
	if broken {
		return nil, ErrChainBroken
	}
	rows, err := l.db.QueryContext(ctx, `SELECT seq, body FROM events WHERE subj_id = ? AND type IN (?, ?) ORDER BY seq`,
		recordingID, TRecCheckpoint, TRecSealed)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Event
	for rows.Next() {
		var seq int64
		var body string
		if err := rows.Scan(&seq, &body); err != nil {
			return nil, err
		}
		canon, stored, _, err := splitBody([]byte(body))
		var e Event
		if err == nil {
			err = json.Unmarshal([]byte(body), &e)
		}
		if err == nil {
			var h string
			if h, err = chainHash(e.Prev, canon); err == nil && (!hexEqual(h, stored) || e.Seq != seq) {
				err = errors.New("hash mismatch")
			}
		}
		if err != nil {
			return nil, fmt.Errorf("audit: event %d anchoring recording %s is corrupt: %v", seq, recordingID, err)
		}
		if e.Subject == nil || e.Subject.ID != recordingID {
			continue
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
