package audit

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/devpatf/ferret/internal/secrets"
	"github.com/devpatf/ferret/internal/store"
)

type memSettings struct {
	mu sync.Mutex
	m  map[string][]byte
}

func newMemSettings() *memSettings { return &memSettings{m: map[string][]byte{}} }

func (s *memSettings) GetSetting(_ context.Context, key string, v any) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.m[key]
	if !ok {
		return store.ErrNotFound
	}
	return json.Unmarshal(b, v)
}

func (s *memSettings) SetSetting(_ context.Context, key string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[key] = b
	return nil
}

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

type alerts struct {
	mu     sync.Mutex
	titles []string
}

func (a *alerts) Alert(_ context.Context, _, title, _ string) {
	a.mu.Lock()
	a.titles = append(a.titles, title)
	a.mu.Unlock()
}

func (a *alerts) list() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]string(nil), a.titles...)
}

type env struct {
	t        *testing.T
	dir      string
	clock    *fakeClock
	settings *memSettings
	box      *secrets.Box
	alerts   *alerts
	tune     tuning
}

func newEnv(t *testing.T) *env {
	t.Helper()
	box, err := secrets.New(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	return &env{t: t, dir: t.TempDir(), clock: &fakeClock{t: time.Date(2026, 11, 28, 9, 0, 0, 0, time.UTC)},
		settings: newMemSettings(), box: box, alerts: &alerts{}, tune: defaultTuning()}
}

func (e *env) dbPath() string { return filepath.Join(e.dir, "audit.db") }

func (e *env) open() *Log {
	e.t.Helper()
	l, err := open(context.Background(), Options{
		Path: e.dbPath(), SealKeyPath: filepath.Join(e.dir, "seal.key"), Box: e.box, Settings: e.settings,
		Alerter: e.alerts, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: e.clock.Now,
	}, e.tune)
	if err != nil {
		e.t.Fatal(err)
	}
	return l
}

func emitN(t *testing.T, l *Log, n int) []Event {
	t.Helper()
	out := make([]Event, 0, n)
	for i := 0; i < n; i++ {
		e, err := l.Emit(context.Background(), Event{
			Type: TSessionStarted, Severity: SevInfo,
			Actor:   Actor{Kind: ActorUser, ID: "u_1", Name: "alice", IP: "203.0.113.9"},
			Subject: &Subject{Kind: "target", ID: "t_1", Name: "db01", Login: "root"},
			Session: "s_1", Outcome: OutcomeSuccess, Data: map[string]any{"n": i, "via": "jump"},
		})
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, e)
	}
	return out
}

func hasFinding(r *Report, code string) bool {
	for _, f := range r.Findings {
		if f.Code == code && f.Severity == FindingError {
			return true
		}
	}
	return false
}

func errorCodes(r *Report) []string {
	var out []string
	for _, f := range r.Findings {
		if f.Severity == FindingError {
			out = append(out, f.String())
		}
	}
	return out
}
