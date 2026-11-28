package audit

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/base64"
	"errors"
	"strconv"
	"time"
)

// checkpointPayload is the signed checkpoint statement (JCS encoded, signed as is).
type checkpointPayload struct {
	Type  string `json:"type"` // ferret/checkpoint/v1
	Seq   int64  `json:"seq"`
	Hash  string `json:"hash"`
	TS    string `json:"ts"`
	Epoch int64  `json:"epoch"`
	KeyID string `json:"key_id"`
}

// Checkpoint creates a signed checkpoint of the current head now (if anything happened since the
// last one) and returns it; nil means there was nothing new to checkpoint.
func (l *Log) Checkpoint(ctx context.Context) (*Checkpoint, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return nil, ErrClosed
	}
	now := l.now().UTC()
	if err := l.rolloverLocked(ctx, now); err != nil {
		return nil, err
	}
	return l.checkpointLocked(ctx, now, "manual", false)
}

// checkpointLocked signs the current head and appends audit.checkpoint together with the
// checkpoint row. Without force it does nothing if the head is already covered (or the only event
// since the last checkpoint is that checkpoint's own announcement).
func (l *Log) checkpointLocked(ctx context.Context, now time.Time, reason string, force bool) (*Checkpoint, error) {
	if l.head.Seq == 0 || l.signer == nil {
		return nil, nil
	}
	if cp := l.lastCP; cp != nil && (cp.seq == l.head.Seq || (!force && cp.eventSeq == l.head.Seq)) {
		return nil, nil
	}
	ts := now.Truncate(time.Microsecond)
	p := checkpointPayload{Type: checkpointType, Seq: l.head.Seq, Hash: l.head.Hash,
		TS: ts.Format(time.RFC3339Nano), Epoch: l.headEpoch, KeyID: l.signer.keyID}
	payload, err := canonical(p)
	if err != nil {
		return nil, err
	}
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(l.signer.priv, payload))
	tsaState, tsaURL := "none", l.tsaURL
	if tsaURL != "" {
		tsaState = "pending"
	}
	e := Event{
		Type: TAuditCheckpoint, Severity: SevInfo, Actor: systemActor(),
		Subject: &Subject{Kind: "checkpoint", ID: strconv.FormatInt(p.Seq, 10)},
		Data: map[string]any{
			"seq": p.Seq, "hash": p.Hash, "ts": p.TS, "epoch": p.Epoch, "key_id": p.KeyID,
			"signature": sig, "reason": reason,
		},
	}
	out, err := l.appendLocked(ctx, e, now, func(tx *sql.Tx, ev *Event) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO checkpoints(seq,hash,ts,epoch,key_id,payload,signature,event_seq,tsa_state)
			VALUES(?,?,?,?,?,?,?,?,?)`, p.Seq, p.Hash, ts.Format(timeFormat), p.Epoch, p.KeyID, string(payload), sig, ev.Seq, tsaState)
		return err
	})
	if err != nil {
		return nil, err
	}
	l.lastCP = &cpPos{seq: p.Seq, eventSeq: out.Seq, ts: ts}
	if tsaState == "pending" {
		l.startTSA(p.Seq, payload, tsaURL)
	}
	return &Checkpoint{Seq: p.Seq, Hash: p.Hash, TS: ts, Epoch: p.Epoch, KeyID: p.KeyID, Signature: sig}, nil
}

// startTSA requests the timestamp for a pending checkpoint in the background. The request is
// registered before the goroutine starts so that a sink never mistakes it for a stale state.
func (l *Log) startTSA(seq int64, payload []byte, url string) {
	l.tsaMu.Lock()
	if l.tsaInFlight == nil {
		l.tsaInFlight = map[int64]bool{}
	}
	l.tsaInFlight[seq] = true
	l.tsaMu.Unlock()
	l.bg.Add(1)
	go l.fetchTSA(seq, payload, url)
}

// tsaRequested reports whether a timestamp request for seq is still running.
func (l *Log) tsaRequested(seq int64) bool {
	l.tsaMu.Lock()
	defer l.tsaMu.Unlock()
	return l.tsaInFlight[seq]
}

// failTSA gives up on the timestamp of a pending checkpoint (the checkpoint itself stays valid).
func (l *Log) failTSA(ctx context.Context, seq int64, url string) error {
	_, err := l.db.ExecContext(ctx, `UPDATE checkpoints SET tsa_state='failed', tsa_url=coalesce(tsa_url, ?) WHERE seq=? AND tsa_state='pending'`, url, seq)
	return err
}

// recoverTSA handles checkpoints left in tsa_state 'pending' by a crash or a kill during the
// request: they are requested again (or marked failed if no TSA is configured any more), so that
// sinks waiting for the token do not stall forever.
func (l *Log) recoverTSA(ctx context.Context) error {
	rows, err := l.db.QueryContext(ctx, `SELECT seq, payload, coalesce(tsa_url,'') FROM checkpoints WHERE tsa_state='pending' ORDER BY seq`)
	if err != nil {
		return err
	}
	type pend struct {
		seq          int64
		payload, url string
	}
	var ps []pend
	for rows.Next() {
		var p pend
		if err := rows.Scan(&p.seq, &p.payload, &p.url); err != nil {
			rows.Close()
			return err
		}
		ps = append(ps, p)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, p := range ps {
		url := l.tsaURL // the TSA configured now (it may have been removed or replaced)
		if url == "" {
			l.log.Warn("RFC 3161 timestamp left pending without a TSA; marking it failed", "seq", p.seq)
			if err := l.failTSA(ctx, p.seq, ""); err != nil {
				return err
			}
			continue
		}
		l.log.Info("requesting RFC 3161 timestamp left pending", "seq", p.seq)
		l.startTSA(p.seq, []byte(p.payload), url)
	}
	return nil
}

func (l *Log) fetchTSA(seq int64, payload []byte, url string) {
	defer l.bg.Done()
	defer func() {
		l.tsaMu.Lock()
		delete(l.tsaInFlight, seq)
		l.tsaMu.Unlock()
		l.sinkMu.RLock()
		for _, w := range l.workers {
			w.wake()
		}
		l.sinkMu.RUnlock()
	}()
	ctx, cancel := context.WithTimeout(l.bgCtx, l.tune.tsaTimeout)
	defer cancel()
	token, t, err := requestTimestamp(ctx, nil, url, payload)
	db := context.Background()
	if err != nil && l.bgCtx.Err() != nil {
		return // shutting down: stays pending and is requested again at the next start
	}
	if err != nil {
		l.log.Warn("RFC 3161 timestamp failed", "seq", seq, "err", err)
		_, _ = l.db.ExecContext(db, `UPDATE checkpoints SET tsa_state='failed', tsa_url=? WHERE seq=? AND tsa_state='pending'`, url, seq)
		return
	}
	if _, err := l.db.ExecContext(db, `UPDATE checkpoints SET tsa_state='done', tsa_url=?, tsa_time=?, tsa_token=? WHERE seq=? AND tsa_state='pending'`,
		url, t.UTC().Format(timeFormat), base64.StdEncoding.EncodeToString(token), seq); err != nil {
		l.log.Warn("store RFC 3161 timestamp", "seq", seq, "err", err)
		_ = l.failTSA(db, seq, url)
	}
}

// checkpointRecord is a full row of the checkpoints table.
type checkpointRecord struct {
	Seq       int64  `json:"seq"`
	Hash      string `json:"hash"`
	TS        string `json:"ts"`
	Epoch     int64  `json:"epoch"`
	KeyID     string `json:"key_id"`
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
	EventSeq  int64  `json:"event_seq"`
	TSAState  string `json:"tsa_state"`
	TSAURL    string `json:"tsa_url,omitempty"`
	TSATime   string `json:"tsa_time,omitempty"`
	TSAToken  string `json:"tsa_token,omitempty"`
}

const cpCols = `seq,hash,ts,epoch,key_id,payload,signature,event_seq,tsa_state,coalesce(tsa_url,''),coalesce(tsa_time,''),coalesce(tsa_token,'')`

func scanCheckpoint(r interface{ Scan(...any) error }) (*checkpointRecord, error) {
	var c checkpointRecord
	err := r.Scan(&c.Seq, &c.Hash, &c.TS, &c.Epoch, &c.KeyID, &c.Payload, &c.Signature, &c.EventSeq, &c.TSAState, &c.TSAURL, &c.TSATime, &c.TSAToken)
	return &c, err
}

func (c *checkpointRecord) public(delivered map[string]bool) Checkpoint {
	ts, _ := time.Parse(time.RFC3339Nano, c.TS)
	out := Checkpoint{Seq: c.Seq, Hash: c.Hash, TS: ts, Epoch: c.Epoch, KeyID: c.KeyID, Signature: c.Signature, Delivered: delivered}
	if c.TSAState == "done" && c.TSAToken != "" {
		t, _ := time.Parse(time.RFC3339Nano, c.TSATime)
		out.TSA = &TSAInfo{URL: c.TSAURL, Time: t, Token: c.TSAToken}
	}
	if out.Delivered == nil {
		out.Delivered = map[string]bool{}
	}
	return out
}

// Checkpoints lists checkpoints, newest first. cursor is the seq of the last item of the previous
// page.
func (l *Log) Checkpoints(ctx context.Context, cursor string, limit int) ([]Checkpoint, string, error) {
	limit = clampLimit(limit)
	before := int64(1<<63 - 1)
	if cursor != "" {
		v, err := strconv.ParseInt(cursor, 10, 64)
		if err != nil || v <= 0 {
			return nil, "", errors.New("audit: invalid cursor")
		}
		before = v
	}
	rows, err := l.db.QueryContext(ctx, `SELECT `+cpCols+` FROM checkpoints WHERE seq < ? ORDER BY seq DESC LIMIT ?`, before, limit+1)
	if err != nil {
		return nil, "", err
	}
	defer rows.Close()
	var recs []*checkpointRecord
	for rows.Next() {
		c, err := scanCheckpoint(rows)
		if err != nil {
			return nil, "", err
		}
		recs = append(recs, c)
	}
	if err := rows.Err(); err != nil {
		return nil, "", err
	}
	next := ""
	if len(recs) > limit {
		recs = recs[:limit]
		next = strconv.FormatInt(recs[len(recs)-1].Seq, 10)
	}
	cursors, err := l.sinkCursors(ctx)
	if err != nil {
		return nil, "", err
	}
	out := make([]Checkpoint, 0, len(recs))
	for _, c := range recs {
		out = append(out, c.public(deliveredMap(cursors, c.EventSeq)))
	}
	return out, next, nil
}

func deliveredMap(cursors map[string]int64, eventSeq int64) map[string]bool {
	m := make(map[string]bool, len(cursors))
	for id, cur := range cursors {
		m[id] = cur >= eventSeq
	}
	return m
}

func (l *Log) lastCheckpoint(ctx context.Context) (*Checkpoint, error) {
	c, err := scanCheckpoint(l.db.QueryRowContext(ctx, `SELECT `+cpCols+` FROM checkpoints ORDER BY seq DESC LIMIT 1`))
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

func clampLimit(n int) int {
	switch {
	case n <= 0:
		return 100
	case n > 1000:
		return 1000
	}
	return n
}
