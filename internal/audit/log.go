package audit

import (
	"context"
	"database/sql"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"sync"
	"time"

	"github.com/devpatf/ferret/internal/ids"
	"github.com/devpatf/ferret/internal/secrets"
	"github.com/devpatf/ferret/internal/store"
)

//go:embed migrations/*.sql
var migrationFS embed.FS

// Migrations returns the audit.db migrations.
func Migrations() fs.FS {
	sub, _ := fs.Sub(migrationFS, "migrations")
	return sub
}

// Options configures Open (contracts §4.1).
type Options struct {
	Path        string       // audit.db
	SealKeyPath string       // seal.key
	Box         *secrets.Box // to encrypt the signing key in settings
	Settings    SettingsStore
	Alerter     Alerter // may be nil
	Logger      *slog.Logger
	Now         func() time.Time
}

// Setting keys used by the audit log.
const (
	SettingSigningKey    = "audit.signing_key"
	SettingSinks         = "audit.sinks"
	SettingTSAURL        = "audit.tsa_url"
	SettingAuditDays     = "retention.audit_days"
	purposeSigning       = "audit:signing"
	defaultAuditDays     = 365
	maxEventBytes        = 256 << 10
	timeFormat           = "2006-01-02T15:04:05.000000000Z" // fixed width, sortable (same as store)
	subscriberBufferSize = 256
)

// tuning holds the intervals of the background jobs (unexported so tests can shrink them).
type tuning struct {
	epochLength        time.Duration
	checkpointInterval time.Duration
	checkpointEvents   int64
	heartbeatInterval  time.Duration
	verifyInterval     time.Duration
	fullVerifyInterval time.Duration
	retentionInterval  time.Duration
	lagThreshold       time.Duration
	sinkBatch          int
	retryMin, retryMax time.Duration
	tsaTimeout         time.Duration
}

func defaultTuning() tuning {
	return tuning{
		epochLength:        DefaultEpochLength,
		checkpointInterval: 5 * time.Minute,
		checkpointEvents:   1000,
		heartbeatInterval:  time.Minute,
		verifyInterval:     time.Hour,
		fullVerifyInterval: 24 * time.Hour,
		retentionInterval:  time.Hour,
		lagThreshold:       5 * time.Minute,
		sinkBatch:          500,
		retryMin:           time.Second,
		retryMax:           2 * time.Minute,
		tsaTimeout:         15 * time.Second,
	}
}

type cpPos struct {
	seq, eventSeq int64
	ts            time.Time
}

type rotation struct{ from, to, steps int64 }

// Log is the tamper-evident audit log backed by audit.db.
type Log struct {
	o    Options
	db   *sql.DB
	log  *slog.Logger
	now  func() time.Time
	tune tuning

	mu        sync.Mutex // serialises all chain writes
	closed    bool
	dirty     bool // head must be reloaded from the DB before the next write
	head      ChainPos
	headEpoch int64
	seal      *sealState
	signer    *signer
	lastCP    *cpPos
	pendingRT *rotation
	tsaURL    string

	tsaMu       sync.Mutex
	tsaInFlight map[int64]bool // checkpoints whose RFC 3161 request is running

	k0        []byte // K_0, kept only until SealSetup has shown it
	firstTime bool

	subMu   sync.Mutex
	subs    map[int]chan Event
	nextSub int

	cpSignal chan struct{}
	bg       sync.WaitGroup
	bgCtx    context.Context
	bgCancel context.CancelFunc

	sinkMu   sync.RWMutex
	sinkCfg  []SinkConfig
	workers  map[string]*sinkWorker
	runCtx   context.Context
	sinkWG   sync.WaitGroup
	sinkStop context.CancelFunc

	stMu       sync.Mutex
	lastVerify *VerifyResult
	broken     bool
}

// Open opens (and on first start creates) audit.db and seal.key.
func Open(ctx context.Context, o Options) (*Log, error) {
	return open(ctx, o, defaultTuning())
}

func open(ctx context.Context, o Options, t tuning) (*Log, error) {
	if o.Path == "" || o.SealKeyPath == "" {
		return nil, errors.New("audit: Path and SealKeyPath are required")
	}
	if o.Box == nil || o.Settings == nil {
		return nil, errors.New("audit: Box and Settings are required")
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	db, err := store.Open(o.Path)
	if err != nil {
		return nil, fmt.Errorf("audit: %w", err)
	}
	if err := store.Migrate(ctx, db, Migrations()); err != nil {
		db.Close()
		return nil, fmt.Errorf("audit: migrate: %w", err)
	}
	l := &Log{
		o: o, db: db, log: o.Logger.With("component", "audit"), now: o.Now, tune: t,
		subs: map[int]chan Event{}, cpSignal: make(chan struct{}, 1), workers: map[string]*sinkWorker{},
	}
	l.bgCtx, l.bgCancel = context.WithCancel(context.Background())
	if err := l.init(ctx); err != nil {
		l.bgCancel()
		db.Close()
		return nil, err
	}
	if err := l.recoverTSA(ctx); err != nil {
		l.bgCancel()
		l.bg.Wait()
		db.Close()
		return nil, fmt.Errorf("audit: recover pending timestamps: %w", err)
	}
	return l, nil
}

func (l *Log) init(ctx context.Context) error {
	meta, err := readMeta(ctx, l.db)
	if err != nil {
		return err
	}
	if err := l.loadHead(ctx); err != nil {
		return err
	}
	now := l.now().UTC()
	if meta["seal_fingerprint"] == "" {
		if l.head.Seq != 0 {
			return errors.New("audit: audit.db has events but no seal metadata")
		}
		if _, err := os.Stat(l.o.SealKeyPath); err == nil {
			return fmt.Errorf("audit: %s exists but audit.db is new; move the stale seal key away", l.o.SealKeyPath)
		}
		s, k0, err := newSeal(l.o.SealKeyPath, now, l.tune.epochLength)
		if err != nil {
			return fmt.Errorf("audit: create seal key: %w", err)
		}
		if err := writeMeta(ctx, l.db, map[string]string{
			"format":           "ferret-audit/v1",
			"created":          now.Format(time.RFC3339),
			"seal_fingerprint": s.fingerprint,
			"seal_start":       fmt.Sprint(s.start.Unix()),
			"epoch_seconds":    fmt.Sprint(int64(s.length / time.Second)),
		}); err != nil {
			os.Remove(l.o.SealKeyPath)
			return err
		}
		l.seal, l.k0, l.firstTime = s, k0, true
	} else {
		s, err := loadSeal(l.o.SealKeyPath)
		if err != nil {
			return fmt.Errorf("audit: %w (the seal key belongs next to audit.db)", err)
		}
		if !hexEqual(s.fingerprint, meta["seal_fingerprint"]) {
			return errors.New("audit: seal.key does not belong to this audit.db (fingerprint mismatch)")
		}
		if fmt.Sprint(s.start.Unix()) != meta["seal_start"] || fmt.Sprint(int64(s.length/time.Second)) != meta["epoch_seconds"] {
			return errors.New("audit: seal.key epoch schedule does not match audit.db")
		}
		l.seal = s
		if s.epoch < l.headEpoch { // seal.key restored from an older backup
			if _, err := s.advance(l.headEpoch); err != nil {
				return err
			}
		}
	}
	if err := l.loadLastCheckpoint(ctx); err != nil {
		return err
	}
	if l.o.Settings != nil {
		var u string
		if err := l.o.Settings.GetSetting(ctx, SettingTSAURL, &u); err == nil {
			l.tsaURL = u
		}
	}
	l.stMu.Lock()
	l.broken = meta["broken"] == "1"
	if v := meta["last_verify"]; v != "" {
		var r VerifyResult
		if json.Unmarshal([]byte(v), &r) == nil {
			l.lastVerify = &r
		}
	}
	l.stMu.Unlock()

	l.mu.Lock()
	defer l.mu.Unlock()
	if l.firstTime {
		if _, err := l.appendLocked(ctx, Event{
			Type: TSealRotated, Severity: SevNotice, Actor: systemActor(),
			Subject: &Subject{Kind: "key", ID: "seal", Name: "seal"},
			Data: map[string]any{
				"reason": "setup", "from_epoch": 0, "to_epoch": l.seal.epoch, "steps": l.seal.epoch,
				"fingerprint": l.seal.fingerprint, "start": l.seal.start.Format(time.RFC3339),
				"epoch_seconds": int64(l.seal.length / time.Second),
			},
		}, now, nil); err != nil {
			return err
		}
	}
	if err := l.initSigningKeyLocked(ctx, now); err != nil {
		return err
	}
	if err := l.rolloverLocked(ctx, now); err != nil {
		return err
	}
	return l.loadSinkConfig(ctx)
}

func systemActor() Actor { return Actor{Kind: ActorSystem, Name: "ferret"} }

func readMeta(ctx context.Context, db *sql.DB) (map[string]string, error) {
	rows, err := db.QueryContext(ctx, `SELECT key, value FROM meta`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	m := map[string]string{}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		m[k] = v
	}
	return m, rows.Err()
}

func writeMeta(ctx context.Context, db *sql.DB, kv map[string]string) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for k, v := range kv {
		if _, err := tx.ExecContext(ctx, `INSERT INTO meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, k, v); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (l *Log) loadHead(ctx context.Context) error {
	var seq, epoch int64
	var hash, ts string
	err := l.db.QueryRowContext(ctx, `SELECT seq, hash, ts, epoch FROM events ORDER BY seq DESC LIMIT 1`).Scan(&seq, &hash, &ts, &epoch)
	if errors.Is(err, sql.ErrNoRows) {
		// After retention the chain may continue from a pruned range: the newest event is always
		// retained, so an empty table really is an empty chain.
		l.head, l.headEpoch = ChainPos{Hash: GenesisPrev}, 0
		return nil
	}
	if err != nil {
		return err
	}
	t, _ := time.Parse(time.RFC3339Nano, ts)
	l.head, l.headEpoch = ChainPos{Seq: seq, Hash: hash, TS: t}, epoch
	return nil
}

func (l *Log) loadLastCheckpoint(ctx context.Context) error {
	var seq, ev int64
	var ts string
	err := l.db.QueryRowContext(ctx, `SELECT seq, event_seq, ts FROM checkpoints ORDER BY seq DESC LIMIT 1`).Scan(&seq, &ev, &ts)
	if errors.Is(err, sql.ErrNoRows) {
		l.lastCP = nil
		return nil
	}
	if err != nil {
		return err
	}
	t, _ := time.Parse(time.RFC3339Nano, ts)
	l.lastCP = &cpPos{seq: seq, eventSeq: ev, ts: t}
	return nil
}

// SealSetup returns the verification key (K_0 and epoch schedule) exactly once, on the first start
// of a new audit log. Afterwards K_0 is wiped from memory and ("", false) is returned.
func (l *Log) SealSetup() (verificationKey string, firstTime bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.k0 == nil {
		return "", false
	}
	vk := FormatVerificationKey(l.k0, l.seal.start, l.seal.length)
	wipe(l.k0)
	l.k0 = nil
	return vk, l.firstTime
}

// Emit appends e to the chain. It returns after the event is committed to audit.db. Writes are
// serialised; on error nothing was recorded.
func (l *Log) Emit(ctx context.Context, e Event) (Event, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.emitLocked(ctx, e, nil)
}

type txHook func(tx *sql.Tx, e *Event) error

func (l *Log) emitLocked(ctx context.Context, e Event, hook txHook) (Event, error) {
	if l.closed {
		return e, ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return e, err
	}
	now := l.now().UTC()
	if err := l.rolloverLocked(ctx, now); err != nil {
		return e, err
	}
	if err := l.segmentLocked(ctx, now); err != nil {
		return e, err
	}
	return l.appendLocked(ctx, e, now, hook)
}

// segmentLocked seals the previous day's segment with a checkpoint before the first event of a new
// day is written, so that retention can later remove whole days without breaking verifiability.
func (l *Log) segmentLocked(ctx context.Context, now time.Time) error {
	if l.head.Seq > 0 && dayOf(l.head.TS) != dayOf(now) && (l.lastCP == nil || l.lastCP.seq != l.head.Seq) {
		if _, err := l.checkpointLocked(ctx, now, "segment", true); err != nil {
			return fmt.Errorf("audit: segment checkpoint: %w", err)
		}
	}
	return nil
}

// rolloverLocked evolves the seal key to the epoch of now and records seal.rotated.
func (l *Log) rolloverLocked(ctx context.Context, now time.Time) error {
	if target := l.seal.epochAt(now); target > l.seal.epoch {
		from := l.seal.epoch
		steps, err := l.seal.advance(target)
		if err != nil {
			return fmt.Errorf("audit: %w", err)
		}
		if l.pendingRT != nil {
			from, steps = l.pendingRT.from, steps+l.pendingRT.steps
		}
		l.pendingRT = &rotation{from: from, to: target, steps: steps}
	}
	if rt := l.pendingRT; rt != nil {
		if err := l.segmentLocked(ctx, now); err != nil {
			return err
		}
		reason := "epoch"
		if rt.steps > 1 {
			reason = "catch-up"
		}
		if _, err := l.appendLocked(ctx, Event{
			Type: TSealRotated, Severity: SevInfo, Actor: systemActor(),
			Subject: &Subject{Kind: "key", ID: "seal", Name: "seal"},
			Data:    map[string]any{"reason": reason, "from_epoch": rt.from, "to_epoch": rt.to, "steps": rt.steps},
		}, now, nil); err != nil {
			return err
		}
		l.pendingRT = nil
	}
	return nil
}

var validSeverity = map[string]bool{SevInfo: true, SevNotice: true, SevWarning: true, SevHigh: true, SevCritical: true}

// appendLocked assigns the writer fields, hashes, seals and commits one event.
func (l *Log) appendLocked(ctx context.Context, e Event, now time.Time, hook txHook) (Event, error) {
	if l.closed {
		return e, ErrClosed
	}
	if l.dirty {
		if err := l.loadHead(ctx); err != nil {
			return e, err
		}
		if err := l.loadLastCheckpoint(ctx); err != nil {
			return e, err
		}
		l.dirty = false
	}
	if e.Type == "" || len(e.Type) > 64 {
		return e, errors.New("audit: event type required (max 64 characters)")
	}
	if e.Severity == "" {
		e.Severity = SevInfo
	}
	if !validSeverity[e.Severity] {
		return e, fmt.Errorf("audit: invalid severity %q", e.Severity)
	}
	if e.Actor.Kind == "" {
		e.Actor.Kind = ActorSystem
	}
	// The writer's clock is authoritative (monotonic within the chain); a timestamp supplied by
	// the caller is preserved as data.occurred_at.
	ts := now.Truncate(time.Microsecond)
	if ts.Before(l.head.TS) {
		ts = l.head.TS
	}
	if !e.TS.IsZero() {
		d := make(map[string]any, len(e.Data)+1)
		for k, v := range e.Data {
			d[k] = v
		}
		if _, exists := d["occurred_at"]; !exists {
			d["occurred_at"] = e.TS.UTC().Format(time.RFC3339Nano)
		}
		e.Data = d
	}
	e.Seq = l.head.Seq + 1
	e.ID = ids.UUIDv7()
	e.TS = ts
	e.Epoch = l.seal.epoch
	e.Prev = l.head.Hash
	e.Hash, e.Seal = "", ""
	canon, err := eventCanonical(&e)
	if err != nil {
		return e, fmt.Errorf("audit: encode event: %w", err)
	}
	if len(canon) > maxEventBytes {
		return e, fmt.Errorf("audit: event too large (%d bytes)", len(canon))
	}
	if e.Hash, err = chainHash(e.Prev, canon); err != nil {
		return e, err
	}
	if e.Seal, err = l.seal.seal(e.Hash); err != nil {
		return e, err
	}
	body, err := canonical(&e)
	if err != nil {
		return e, err
	}
	var out Event
	if err := json.Unmarshal(body, &out); err != nil {
		return e, err
	}
	if err := l.commit(ctx, &out, body, hook); err != nil {
		return e, fmt.Errorf("audit: write event: %w", err)
	}
	l.head = ChainPos{Seq: out.Seq, Hash: out.Hash, TS: out.TS}
	l.headEpoch = out.Epoch
	l.afterAppend(out)
	return out, nil
}

func (l *Log) commit(ctx context.Context, e *Event, body []byte, hook txHook) error {
	tx, err := l.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var subj Subject
	if e.Subject != nil {
		subj = *e.Subject
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO events(seq,id,ts,day,type,severity,actor_id,actor_name,subj_id,subj_name,session,outcome,epoch,hash,body)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		e.Seq, e.ID, e.TS.UTC().Format(timeFormat), dayOf(e.TS), e.Type, e.Severity, e.Actor.ID, e.Actor.Name,
		subj.ID, subj.Name, e.Session, e.Outcome, e.Epoch, e.Hash, string(body)); err != nil {
		return err
	}
	if hook != nil {
		if err := hook(tx, e); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		l.dirty = true // be conservative: re-read the head before the next write
		return err
	}
	return nil
}

func (l *Log) afterAppend(e Event) {
	if l.lastCP == nil || e.Seq-l.lastCP.seq >= l.tune.checkpointEvents {
		select {
		case l.cpSignal <- struct{}{}:
		default:
		}
	}
	l.subMu.Lock()
	for _, ch := range l.subs {
		select {
		case ch <- e:
		default: // slow subscriber: drop (SSE is best effort; the chain is authoritative)
		}
	}
	l.subMu.Unlock()
	l.sinkMu.RLock()
	for _, w := range l.workers {
		w.noteAppended(e.TS)
		w.wake()
	}
	l.sinkMu.RUnlock()
}

func dayOf(t time.Time) string { return t.UTC().Format("2006-01-02") }

// Subscribe returns a channel that receives every newly appended event. Slow consumers miss
// events. Call cancel to release the subscription.
func (l *Log) Subscribe() (<-chan Event, func()) {
	ch := make(chan Event, subscriberBufferSize)
	l.subMu.Lock()
	id := l.nextSub
	l.nextSub++
	l.subs[id] = ch
	l.subMu.Unlock()
	return ch, func() {
		l.subMu.Lock()
		defer l.subMu.Unlock()
		if c, ok := l.subs[id]; ok {
			delete(l.subs, id)
			close(c)
		}
	}
}

// Close writes a final checkpoint, stops background work and closes audit.db.
func (l *Log) Close() error {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return nil
	}
	if _, err := l.checkpointLocked(context.Background(), l.now().UTC(), "shutdown", false); err != nil {
		l.log.Warn("final checkpoint failed", "err", err)
	}
	l.closed = true
	wipe(l.k0)
	l.k0 = nil
	l.mu.Unlock()
	l.stopSinks()
	l.bgCancel()
	l.bg.Wait()
	l.subMu.Lock()
	for id, ch := range l.subs {
		delete(l.subs, id)
		close(ch)
	}
	l.subMu.Unlock()
	l.mu.Lock()
	wipe(l.seal.key)
	if l.signer != nil {
		wipe(l.signer.priv)
	}
	l.mu.Unlock()
	return l.db.Close()
}

func (l *Log) alert(ctx context.Context, severity, title, body string) {
	if l.o.Alerter != nil {
		l.o.Alerter.Alert(ctx, severity, title, body)
	}
}
