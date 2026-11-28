package audit

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"strings"
	"sync"
	"time"

	"github.com/devpatf/ferret/internal/ids"
	"github.com/devpatf/ferret/internal/store"
)

// outEvent is an event as delivered to sinks: the canonical stored body plus index fields.
type outEvent struct {
	Seq    int64
	TS     time.Time
	Type   string
	SubjID string
	Body   []byte
}

// heartbeat is sent to every sink once a minute; it is not part of the chain.
type heartbeat struct {
	Type string    `json:"type"` // audit.heartbeat
	TS   time.Time `json:"ts"`
	Head ChainPos  `json:"head"`
}

// THeartbeat is the type of the per-minute sink heartbeat (not a chain event).
const THeartbeat = "audit.heartbeat"

type sink interface {
	deliver(ctx context.Context, batch []outEvent) error
	heartbeat(ctx context.Context, hb heartbeat) error
	// minAge delays delivery until the oldest pending event is this old (segment building).
	minAge() time.Duration
	detail() map[string]any
	close() error
}

// errNotReady makes a worker retry a batch soon without counting a failure.
var errNotReady = errors.New("sink not ready")

// secretFields lists, per sink kind, the option fields that are stored encrypted.
var secretFields = map[string][]string{
	SinkWebhook: {"secret"},
	SinkS3:      {"secret_key"},
	SinkSyslog:  {"client_key_pem"},
	SinkFile:    nil,
}

func secretPurpose(sinkID, field string) string { return "audit:sink:" + sinkID + ":" + field }

// sinkSecret returns the decrypted value of a secret option field.
func (l *Log) sinkSecret(cfg SinkConfig, field string) (string, error) {
	if v, ok := cfg.Options[field].(string); ok && v != "" {
		return v, nil
	}
	enc, _ := cfg.Options[field+"_enc"].(string)
	if enc == "" {
		return "", nil
	}
	ct, err := base64.StdEncoding.DecodeString(enc)
	if err != nil {
		return "", fmt.Errorf("sink %s: %s_enc is not base64", cfg.ID, field)
	}
	pt, err := l.o.Box.Open(secretPurpose(cfg.ID, field), ct)
	if err != nil {
		return "", fmt.Errorf("sink %s: cannot decrypt %s", cfg.ID, field)
	}
	return string(pt), nil
}

func (l *Log) newSink(ctx context.Context, cfg SinkConfig, validate bool) (sink, error) {
	switch cfg.Kind {
	case SinkFile:
		return newFileSink(cfg)
	case SinkWebhook:
		secret, err := l.sinkSecret(cfg, "secret")
		if err != nil {
			return nil, err
		}
		return newWebhookSink(cfg, secret)
	case SinkSyslog:
		key, err := l.sinkSecret(cfg, "client_key_pem")
		if err != nil {
			return nil, err
		}
		return newSyslogSink(cfg, key)
	case SinkS3:
		secret, err := l.sinkSecret(cfg, "secret_key")
		if err != nil {
			return nil, err
		}
		return newS3Sink(ctx, l, cfg, secret, validate)
	}
	return nil, fmt.Errorf("sink %s: unknown kind %q", cfg.ID, cfg.Kind)
}

func (l *Log) loadSinkConfig(ctx context.Context) error {
	var cfg []SinkConfig
	if err := l.o.Settings.GetSetting(ctx, SettingSinks, &cfg); err != nil && !errors.Is(err, store.ErrNotFound) {
		return fmt.Errorf("audit: read %s: %w", SettingSinks, err)
	}
	l.sinkMu.Lock()
	defer l.sinkMu.Unlock()
	l.sinkCfg = cfg
	for _, c := range cfg {
		if !c.Enabled {
			continue
		}
		w, err := l.newWorker(ctx, c, false)
		if err != nil {
			// A broken sink must not stop the bastion from starting; it shows up as unhealthy.
			l.log.Error("audit sink unavailable", "sink", c.ID, "err", err)
			w = &sinkWorker{l: l, cfg: c, wakeCh: make(chan struct{}, 1), lastErr: err.Error(), broken: true}
			w.initState(ctx)
		}
		l.workers[c.ID] = w
	}
	return nil
}

// ConfigureSinks validates, stores (setting audit.sinks, secrets encrypted) and applies cfg.
// S3 sinks are checked for Object Lock. The caller audits the change (config.changed).
func (l *Log) ConfigureSinks(ctx context.Context, cfg []SinkConfig) error {
	seen := map[string]bool{}
	validated := map[string]sink{}
	defer func() {
		for _, s := range validated {
			s.close()
		}
	}()
	out := make([]SinkConfig, 0, len(cfg))
	for _, c := range cfg {
		if c.ID == "" {
			c.ID = ids.New("snk")
		}
		if !validRecordingID(c.ID) {
			return fmt.Errorf("audit: invalid sink id %q", c.ID)
		}
		if seen[c.ID] {
			return fmt.Errorf("audit: duplicate sink id %q", c.ID)
		}
		seen[c.ID] = true
		fields, ok := secretFields[c.Kind]
		if !ok {
			return fmt.Errorf("audit: sink %s: unknown kind %q", c.ID, c.Kind)
		}
		opts := make(map[string]any, len(c.Options))
		for k, v := range c.Options {
			opts[k] = v
		}
		c.Options = opts
		// Validate with the plain secrets (S3: Object Lock check), then store them encrypted.
		s, err := l.newSink(ctx, c, c.Enabled)
		if err != nil {
			return fmt.Errorf("audit: %w", err)
		}
		validated[c.ID] = s
		for _, f := range fields {
			v, _ := opts[f].(string)
			delete(opts, f)
			if v == "" {
				continue
			}
			ct, err := l.o.Box.Seal(secretPurpose(c.ID, f), []byte(v))
			if err != nil {
				return err
			}
			opts[f+"_enc"] = base64.StdEncoding.EncodeToString(ct)
		}
		out = append(out, c)
	}
	if err := l.o.Settings.SetSetting(ctx, SettingSinks, out); err != nil {
		return err
	}
	l.sinkMu.Lock()
	old := l.workers
	l.workers = map[string]*sinkWorker{}
	l.sinkCfg = out
	l.sinkMu.Unlock()
	for _, w := range old {
		w.stop()
	}
	for _, c := range out {
		if !c.Enabled {
			continue
		}
		w := &sinkWorker{l: l, cfg: c, s: validated[c.ID], wakeCh: make(chan struct{}, 1)}
		delete(validated, c.ID)
		if err := w.initState(ctx); err != nil {
			w.s.close()
			return err
		}
		l.sinkMu.Lock()
		l.workers[c.ID] = w
		if l.runCtx != nil {
			l.startWorker(w)
		}
		l.sinkMu.Unlock()
	}
	return nil
}

// sinkWorker delivers the outbox (events with seq > cursor) to one sink, in order, at least once.
type sinkWorker struct {
	l      *Log
	cfg    SinkConfig
	s      sink
	wakeCh chan struct{}
	cancel context.CancelFunc
	done   chan struct{}
	broken bool // sink could not be constructed

	mu           sync.Mutex
	cursor       int64
	firstPending time.Time // ts of the oldest undelivered event (zero: caught up)
	lastDelivery *time.Time
	lastErr      string
	failures     int
}

func (l *Log) newWorker(ctx context.Context, c SinkConfig, validate bool) (*sinkWorker, error) {
	s, err := l.newSink(ctx, c, validate)
	if err != nil {
		return nil, err
	}
	w := &sinkWorker{l: l, cfg: c, s: s, wakeCh: make(chan struct{}, 1)}
	if err := w.initState(ctx); err != nil {
		s.close()
		return nil, err
	}
	return w, nil
}

func (w *sinkWorker) initState(ctx context.Context) error {
	db := w.l.db
	if _, err := db.ExecContext(ctx, `INSERT INTO sink_cursors(sink_id) VALUES(?) ON CONFLICT(sink_id) DO NOTHING`, w.cfg.ID); err != nil {
		return err
	}
	var cur int64
	var at, lastErr sql.NullString
	if err := db.QueryRowContext(ctx, `SELECT delivered_seq, delivered_at, last_error FROM sink_cursors WHERE sink_id=?`, w.cfg.ID).Scan(&cur, &at, &lastErr); err != nil {
		return err
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.cursor = cur
	if at.Valid {
		t, _ := time.Parse(time.RFC3339Nano, at.String)
		w.lastDelivery = &t
	}
	if w.lastErr == "" {
		w.lastErr = lastErr.String
	}
	var ts sql.NullString
	if err := db.QueryRowContext(ctx, `SELECT min(ts) FROM events WHERE seq > ?`, cur).Scan(&ts); err != nil {
		return err
	}
	if ts.Valid {
		w.firstPending, _ = time.Parse(time.RFC3339Nano, ts.String)
	}
	return nil
}

func (w *sinkWorker) wake() {
	select {
	case w.wakeCh <- struct{}{}:
	default:
	}
}

// noteAppended keeps the lag estimate current even while the worker sleeps.
func (w *sinkWorker) noteAppended(ts time.Time) {
	w.mu.Lock()
	if w.firstPending.IsZero() {
		w.firstPending = ts
	}
	w.mu.Unlock()
}

func (l *Log) startSinks(ctx context.Context) {
	l.sinkMu.Lock()
	defer l.sinkMu.Unlock()
	l.runCtx, l.sinkStop = context.WithCancel(ctx)
	for _, w := range l.workers {
		l.startWorker(w)
	}
}

// startWorker must be called with sinkMu held and runCtx set.
func (l *Log) startWorker(w *sinkWorker) {
	if w.broken || w.done != nil {
		return
	}
	ctx, cancel := context.WithCancel(l.runCtx)
	w.cancel, w.done = cancel, make(chan struct{})
	l.sinkWG.Add(1)
	go func() {
		defer l.sinkWG.Done()
		defer close(w.done)
		w.run(ctx)
	}()
}

func (w *sinkWorker) stop() {
	if w.cancel != nil {
		w.cancel()
		<-w.done
	}
	if w.s != nil {
		w.s.close()
	}
}

func (l *Log) stopSinks() {
	l.sinkMu.Lock()
	ws := make([]*sinkWorker, 0, len(l.workers))
	for _, w := range l.workers {
		ws = append(ws, w)
	}
	if l.sinkStop != nil {
		l.sinkStop()
	}
	l.runCtx = nil
	l.sinkMu.Unlock()
	for _, w := range ws {
		w.stop()
		w.cancel, w.done = nil, nil
	}
	l.sinkWG.Wait()
}

func (w *sinkWorker) run(ctx context.Context) {
	hb := time.NewTicker(w.l.tune.heartbeatInterval)
	defer hb.Stop()
	wait := func(d time.Duration) bool {
		var t <-chan time.Time
		if d > 0 {
			timer := time.NewTimer(d)
			defer timer.Stop()
			t = timer.C
		}
		select {
		case <-ctx.Done():
			return false
		case <-w.wakeCh:
		case <-t:
		case <-hb.C:
			w.sendHeartbeat(ctx)
		}
		return true
	}
	w.sendHeartbeat(ctx)
	for ctx.Err() == nil {
		batch, err := w.l.readOutbox(ctx, w.current(), w.l.tune.sinkBatch)
		if err != nil {
			w.fail(ctx, err)
			if !wait(w.backoff()) {
				return
			}
			continue
		}
		if len(batch) == 0 {
			w.mu.Lock()
			w.firstPending = time.Time{}
			w.mu.Unlock()
			if !wait(0) {
				return
			}
			continue
		}
		w.mu.Lock()
		w.firstPending = batch[0].TS
		w.mu.Unlock()
		if age := w.s.minAge(); age > 0 && len(batch) < w.l.tune.sinkBatch {
			if d := age - w.l.now().Sub(batch[0].TS); d > 0 {
				if !waitTimer(ctx, d, hb.C, w.sendHeartbeat) {
					return
				}
				continue
			}
		}
		dctx, cancel := context.WithTimeout(ctx, time.Minute)
		err = w.s.deliver(dctx, batch)
		cancel()
		if errors.Is(err, errNotReady) {
			w.notReady(err)
			if !waitTimer(ctx, time.Second, hb.C, w.sendHeartbeat) {
				return
			}
			continue
		}
		if err != nil {
			w.fail(ctx, err)
			if !wait(w.backoff()) {
				return
			}
			continue
		}
		if err := w.advance(ctx, batch[len(batch)-1].Seq); err != nil {
			w.fail(ctx, err)
			if !wait(w.backoff()) {
				return
			}
		}
	}
}

// waitTimer sleeps d without reacting to wake-ups (used while a segment fills up).
func waitTimer(ctx context.Context, d time.Duration, hb <-chan time.Time, onHB func(context.Context)) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return false
		case <-t.C:
			return true
		case <-hb:
			onHB(ctx)
		}
	}
}

func (w *sinkWorker) current() int64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.cursor
}

func (w *sinkWorker) backoff() time.Duration {
	w.mu.Lock()
	n := w.failures
	w.mu.Unlock()
	d := w.l.tune.retryMin << min(n, 20)
	if d > w.l.tune.retryMax || d <= 0 {
		d = w.l.tune.retryMax
	}
	return d/2 + rand.N(d/2+1)
}

func (w *sinkWorker) fail(ctx context.Context, err error) {
	if ctx.Err() != nil {
		return
	}
	msg := err.Error()
	if len(msg) > 500 {
		msg = msg[:500]
	}
	w.mu.Lock()
	w.failures++
	w.lastErr = msg
	n := w.failures
	w.mu.Unlock()
	if n == 1 || n%10 == 0 {
		w.l.log.Warn("audit sink delivery failed", "sink", w.cfg.ID, "kind", w.cfg.Kind, "failures", n, "err", msg)
	}
	_, _ = w.l.db.ExecContext(context.Background(), `UPDATE sink_cursors SET last_error=?, last_attempt=?, failures=? WHERE sink_id=?`,
		msg, w.l.now().UTC().Format(timeFormat), n, w.cfg.ID)
}

// notReady surfaces why a sink is waiting (without counting a failure); the lag monitor turns a
// long wait into audit.sink.lag with this last_error.
func (w *sinkWorker) notReady(err error) {
	msg := err.Error()
	w.mu.Lock()
	changed := w.lastErr != msg
	w.lastErr = msg
	w.mu.Unlock()
	if changed {
		_, _ = w.l.db.ExecContext(context.Background(), `UPDATE sink_cursors SET last_error=?, last_attempt=? WHERE sink_id=?`,
			msg, w.l.now().UTC().Format(timeFormat), w.cfg.ID)
	}
}

func (w *sinkWorker) advance(ctx context.Context, seq int64) error {
	now := w.l.now().UTC()
	if _, err := w.l.db.ExecContext(ctx, `UPDATE sink_cursors SET delivered_seq=?, delivered_at=?, last_error='', last_attempt=?, failures=0
		WHERE sink_id=? AND delivered_seq < ?`, seq, now.Format(timeFormat), now.Format(timeFormat), w.cfg.ID, seq); err != nil {
		return err
	}
	w.mu.Lock()
	w.cursor, w.lastDelivery, w.lastErr, w.failures = seq, &now, "", 0
	w.mu.Unlock()
	return nil
}

func (w *sinkWorker) sendHeartbeat(ctx context.Context) {
	w.l.mu.Lock()
	head := w.l.head
	w.l.mu.Unlock()
	hctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := w.s.heartbeat(hctx, heartbeat{Type: THeartbeat, TS: w.l.now().UTC(), Head: head}); err != nil && ctx.Err() == nil {
		w.l.log.Warn("audit sink heartbeat failed", "sink", w.cfg.ID, "err", err)
	}
}

func (l *Log) readOutbox(ctx context.Context, after int64, limit int) ([]outEvent, error) {
	rows, err := l.db.QueryContext(ctx, `SELECT seq, ts, type, subj_id, body FROM events WHERE seq > ? ORDER BY seq LIMIT ?`, after, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []outEvent
	for rows.Next() {
		var e outEvent
		var ts, body string
		if err := rows.Scan(&e.Seq, &ts, &e.Type, &e.SubjID, &body); err != nil {
			return nil, err
		}
		e.TS, _ = time.Parse(time.RFC3339Nano, ts)
		e.Body = []byte(body)
		out = append(out, e)
	}
	return out, rows.Err()
}

// status computes the sink status at now.
func (w *sinkWorker) status(now time.Time, head int64, threshold time.Duration) SinkStatus {
	w.mu.Lock()
	defer w.mu.Unlock()
	st := SinkStatus{ID: w.cfg.ID, Kind: w.cfg.Kind, Name: w.cfg.Name, Required: w.cfg.Required, Enabled: w.cfg.Enabled,
		LagEvents: max(head-w.cursor, 0), LastDelivery: w.lastDelivery, LastError: w.lastErr}
	if !w.firstPending.IsZero() && st.LagEvents > 0 {
		st.LagSeconds = max(now.Sub(w.firstPending).Seconds(), 0)
	}
	st.Healthy = !w.broken && st.LagSeconds <= threshold.Seconds()
	if w.s != nil {
		st.Detail = w.s.detail()
	}
	return st
}

// Sinks returns the status of all configured sinks.
func (l *Log) Sinks(ctx context.Context) ([]SinkStatus, error) {
	l.mu.Lock()
	head := l.head.Seq
	l.mu.Unlock()
	now := l.now()
	l.sinkMu.RLock()
	defer l.sinkMu.RUnlock()
	out := make([]SinkStatus, 0, len(l.sinkCfg))
	for _, c := range l.sinkCfg {
		if w := l.workers[c.ID]; w != nil {
			out = append(out, w.status(now, head, l.tune.lagThreshold))
			continue
		}
		out = append(out, SinkStatus{ID: c.ID, Kind: c.Kind, Name: c.Name, Required: c.Required, Enabled: c.Enabled, Healthy: !c.Enabled || !c.Required})
	}
	return out, nil
}

// DeliveryHealthy reports whether every enabled required sink is within the lag budget
// (require_audit_delivery). It does not touch the database.
func (l *Log) DeliveryHealthy() bool {
	l.mu.Lock()
	head := l.head.Seq
	l.mu.Unlock()
	now := l.now()
	l.sinkMu.RLock()
	defer l.sinkMu.RUnlock()
	for _, c := range l.sinkCfg {
		if !c.Enabled || !c.Required {
			continue
		}
		w := l.workers[c.ID]
		if w == nil || !w.status(now, head, l.tune.lagThreshold).Healthy {
			return false
		}
	}
	return true
}

// checkLag emits audit.sink.lag when a sink crosses the lag threshold (in either direction).
func (l *Log) checkLag(ctx context.Context) {
	sts, err := l.Sinks(ctx)
	if err != nil {
		return
	}
	for _, st := range sts {
		if !st.Enabled {
			continue
		}
		lagging := !st.Healthy
		var was int
		if err := l.db.QueryRowContext(ctx, `SELECT lagging FROM sink_cursors WHERE sink_id=?`, st.ID).Scan(&was); err != nil {
			continue
		}
		if lagging == (was == 1) {
			continue
		}
		sev, outcome, title := SevHigh, OutcomeFailure, fmt.Sprintf("Audit sink %q is lagging", st.Name)
		if !lagging {
			sev, outcome, title = SevNotice, OutcomeSuccess, fmt.Sprintf("Audit sink %q recovered", st.Name)
		}
		data := map[string]any{"lagging": lagging, "lag_events": st.LagEvents, "lag_seconds": int64(st.LagSeconds),
			"required": st.Required, "threshold_seconds": int64(l.tune.lagThreshold.Seconds())}
		if st.LastError != "" {
			data["last_error"] = st.LastError
		}
		if _, err := l.Emit(ctx, Event{Type: TAuditSinkLag, Severity: sev, Actor: systemActor(), Outcome: outcome,
			Subject: &Subject{Kind: "sink", ID: st.ID, Name: st.Name}, Data: data}); err != nil {
			l.log.Error("emit audit.sink.lag", "err", err)
			continue
		}
		_, _ = l.db.ExecContext(ctx, `UPDATE sink_cursors SET lagging=? WHERE sink_id=?`, map[bool]int{true: 1}[lagging], st.ID)
		body := fmt.Sprintf("Sink %s (%s): %d events / %ds behind.", st.Name, st.Kind, st.LagEvents, int64(st.LagSeconds))
		if st.LastError != "" {
			body += " Last error: " + st.LastError
		}
		l.alert(ctx, sev, title, body)
	}
}

// minSinkCursor returns the lowest delivered seq over all enabled sinks (-1 if there are none).
func (l *Log) minSinkCursor() int64 {
	l.sinkMu.RLock()
	defer l.sinkMu.RUnlock()
	m := int64(-1)
	for _, c := range l.sinkCfg {
		if !c.Enabled {
			continue
		}
		cur := int64(0)
		if w := l.workers[c.ID]; w != nil {
			cur = w.current()
		}
		if m < 0 || cur < m {
			m = cur
		}
	}
	return m
}

func (l *Log) sinkCursors(ctx context.Context) (map[string]int64, error) {
	l.sinkMu.RLock()
	enabled := map[string]bool{}
	for _, c := range l.sinkCfg {
		if c.Enabled {
			enabled[c.ID] = true
		}
	}
	l.sinkMu.RUnlock()
	rows, err := l.db.QueryContext(ctx, `SELECT sink_id, delivered_seq FROM sink_cursors`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int64{}
	for rows.Next() {
		var id string
		var seq int64
		if err := rows.Scan(&id, &seq); err != nil {
			return nil, err
		}
		if enabled[id] {
			out[id] = seq
		}
	}
	return out, rows.Err()
}

// ---- option helpers ----

func optString(m map[string]any, k string) string {
	s, _ := m[k].(string)
	return strings.TrimSpace(s)
}

func optBool(m map[string]any, k string, def bool) bool {
	if b, ok := m[k].(bool); ok {
		return b
	}
	return def
}

func optInt(m map[string]any, k string, def int) int {
	switch v := m[k].(type) {
	case float64:
		return int(v)
	case int:
		return v
	case int64:
		return int(v)
	case json.Number:
		n, err := v.Int64()
		if err == nil {
			return int(n)
		}
	}
	return def
}
