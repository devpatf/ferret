// Package server wires all Ferret components into the `ferret server` process.
package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/devpatf/ferret/internal/api"
	"github.com/devpatf/ferret/internal/audit"
	"github.com/devpatf/ferret/internal/auth"
	"github.com/devpatf/ferret/internal/buildinfo"
	"github.com/devpatf/ferret/internal/ca"
	"github.com/devpatf/ferret/internal/config"
	"github.com/devpatf/ferret/internal/jit"
	"github.com/devpatf/ferret/internal/notify"
	"github.com/devpatf/ferret/internal/policy"
	"github.com/devpatf/ferret/internal/recording"
	"github.com/devpatf/ferret/internal/secrets"
	"github.com/devpatf/ferret/internal/sessions"
	"github.com/devpatf/ferret/internal/sshd"
	"github.com/devpatf/ferret/internal/store"
	"github.com/devpatf/ferret/internal/webui"
)

// NewLogger builds the process logger from the config.
func NewLogger(cfg *config.Config) *slog.Logger {
	var lvl slog.Level
	_ = lvl.UnmarshalText([]byte(cfg.Log.Level))
	opts := &slog.HandlerOptions{Level: lvl}
	if cfg.Log.Format == "text" {
		return slog.New(slog.NewTextHandler(os.Stderr, opts))
	}
	return slog.New(slog.NewJSONHandler(os.Stderr, opts))
}

// LoadBox loads the master key(s) from the config.
func LoadBox(cfg *config.Config) (*secrets.Box, error) {
	var primary []byte
	var err error
	switch {
	case cfg.MasterKeyFile != "":
		primary, err = secrets.LoadKeyFile(cfg.MasterKeyFile)
	case cfg.MasterKeyEnv != "":
		v := os.Getenv(cfg.MasterKeyEnv)
		if v == "" {
			return nil, fmt.Errorf("master key env %s is empty", cfg.MasterKeyEnv)
		}
		primary, err = secrets.ParseKey([]byte(v))
	default:
		return nil, errors.New("no master key configured")
	}
	if err != nil {
		return nil, fmt.Errorf("master key: %w", err)
	}
	var older [][]byte
	for _, f := range cfg.OldMasterKeys {
		k, err := secrets.LoadKeyFile(f)
		if err != nil {
			return nil, fmt.Errorf("old master key %s: %w", f, err)
		}
		older = append(older, k)
	}
	return secrets.New(primary, older...)
}

// Lock takes the exclusive process lock on the data dir. Only one process may write the audit chain.
func Lock(cfg *config.Config, wait bool) (release func(), err error) {
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(cfg.DataDir, "ferret.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	how := syscall.LOCK_EX
	if !wait {
		how |= syscall.LOCK_NB
	}
	if err := syscall.Flock(int(f.Fd()), how); err != nil {
		f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, errors.New("another ferret process (the server?) holds the data directory lock; use the API/UI instead")
		}
		return nil, err
	}
	return func() { syscall.Flock(int(f.Fd()), syscall.LOCK_UN); f.Close() }, nil
}

// OpenAudit opens the audit log for the given config (used by the server and `ferret admin`).
func OpenAudit(ctx context.Context, cfg *config.Config, st *store.Store, box *secrets.Box, alerter audit.Alerter, logger *slog.Logger) (*audit.Log, error) {
	return audit.Open(ctx, audit.Options{
		Path:        cfg.Path("audit.db"),
		SealKeyPath: cfg.Path("seal.key"),
		Box:         box,
		Settings:    st,
		Alerter:     alerter,
		Logger:      logger,
	})
}

var systemActor = audit.Actor{Kind: audit.ActorSystem, Name: "ferret"}

// Run starts Ferret and blocks until ctx is canceled.
func Run(ctx context.Context, cfg *config.Config) error {
	logger := NewLogger(cfg)
	slog.SetDefault(logger)
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return err
	}
	release, err := Lock(cfg, false)
	if err != nil {
		return err
	}
	defer release()

	box, err := LoadBox(cfg)
	if err != nil {
		return err
	}
	st, err := store.OpenState(ctx, cfg.Path("ferret.db"))
	if err != nil {
		return err
	}
	defer st.Close()

	notifier := notify.New(st, box, nil, logger.With("component", "notify"))
	alog, err := OpenAudit(ctx, cfg, st, box, notifier, logger.With("component", "audit"))
	if err != nil {
		return fmt.Errorf("audit: %w", err)
	}
	if k, first := alog.SealSetup(); first {
		showVerificationKey(k)
	}
	emitSystem := func(typ, sev string, data map[string]any) {
		if _, err := alog.Emit(context.WithoutCancel(ctx), audit.Event{Type: typ, Severity: sev, Actor: systemActor, Outcome: audit.OutcomeSuccess, Data: data}); err != nil {
			logger.Error("audit emit failed", "type", typ, "err", err)
		}
	}
	// Sessions left open by a crash are closed and audited.
	if dangling, err := st.CloseDanglingSessions(ctx, "ferret restarted"); err == nil {
		for _, id := range dangling {
			if _, err := alog.Emit(ctx, audit.Event{Type: audit.TSessionEnded, Severity: audit.SevWarning, Actor: systemActor, Session: id,
				Outcome: audit.OutcomeFailure, Data: map[string]any{"reason": "ferret restarted", "dangling": true}}); err != nil {
				return fmt.Errorf("audit: %w", err)
			}
		}
	}

	rec, err := recording.New(recording.Options{Dir: cfg.Path("recordings"), Audit: alog, Logger: logger.With("component", "recording")})
	if err != nil {
		return fmt.Errorf("recording: %w", err)
	}
	defer rec.Close()

	authority, err := ca.Open(ctx, st, box, st)
	if err != nil {
		return fmt.Errorf("ca: %w", err)
	}
	registry := sessions.NewRegistry()
	engine := policy.New(st)
	engine.ReservedLogins = cfg.ReservedLogins

	authSvc, err := auth.New(auth.Options{Config: cfg, Store: st, Box: box, Audit: alog, Notifier: notifier, Logger: logger.With("component", "auth")})
	if err != nil {
		return fmt.Errorf("auth: %w", err)
	}
	approvals := auth.NewApprovals(authSvc)
	jitSvc := jit.New(jit.Options{Config: cfg, Store: st, Authz: engine, Audit: alog, Notifier: notifier, Registry: registry, Logger: logger.With("component", "jit")})

	sshSrv, err := sshd.New(sshd.Options{
		Config: cfg, Store: st, Authz: engine, Audit: alog, Delivery: alog, Recorder: rec, Registry: registry,
		CA: authority, Approvals: approvals, Box: box, Logger: logger.With("component", "sshd"),
	})
	if err != nil {
		return fmt.Errorf("sshd: %w", err)
	}

	apiSrv, err := api.New(api.Options{
		Config: cfg, Store: st, Box: box, Auth: authSvc, Approvals: approvals, JIT: jitSvc, Policy: engine,
		Audit: auditAdapter{alog}, Recordings: recordingAdapter{rec}, CA: authority, Terminals: sshSrv,
		Tester: testerAdapter{sshSrv}, Registry: registry, Notifier: notifier, UI: webui.Handler(),
		Logger: logger.With("component", "api"), KnownHostsLine: ca.KnownHostsLine,
	})
	if err != nil {
		return fmt.Errorf("api: %w", err)
	}

	sshLn, err := net.Listen("tcp", cfg.Listen.SSH)
	if err != nil {
		return fmt.Errorf("ssh listen: %w", err)
	}
	httpLn, err := net.Listen("tcp", cfg.Listen.HTTP)
	if err != nil {
		sshLn.Close()
		return fmt.Errorf("http listen: %w", err)
	}
	httpSrv := &http.Server{
		Handler:           apiSrv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          slog.NewLogLogger(logger.Handler(), slog.LevelWarn),
	}
	var metricsSrv *http.Server
	if cfg.Listen.Metrics != "" {
		metricsSrv = &http.Server{Addr: cfg.Listen.Metrics, Handler: apiSrv.MetricsHandler(), ReadHeaderTimeout: 10 * time.Second}
	}

	emitSystem(audit.TSystemStarted, audit.SevNotice, map[string]any{"version": buildinfo.Version, "commit": buildinfo.Commit,
		"ssh": cfg.Listen.SSH, "http": cfg.Listen.HTTP})
	logger.Info("ferret started", "version", buildinfo.Version, "ssh", sshLn.Addr().String(), "http", httpLn.Addr().String(), "public_url", cfg.PublicURL)

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	var wg sync.WaitGroup
	errc := make(chan error, 8)
	goRun := func(name string, f func() error) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := f(); err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
				logger.Error("component failed", "component", name, "err", err)
				errc <- fmt.Errorf("%s: %w", name, err)
			}
		}()
	}
	goRun("audit", func() error { return alog.Run(runCtx) })
	goRun("api", func() error { return apiSrv.Run(runCtx) })
	goRun("sshd", func() error { return sshSrv.Serve(runCtx, sshLn) })
	goRun("http", func() error { return httpSrv.Serve(httpLn) })
	if metricsSrv != nil {
		goRun("metrics", metricsSrv.ListenAndServe)
	}
	rv := &revalidator{store: st, ca: authority, registry: registry, audit: alog, logger: logger.With("component", "revalidate")}
	goRun("revalidate", func() error { return rv.run(runCtx) })
	goRun("retention", func() error { return recordingRetention(runCtx, st, rec, logger) })

	var runErr error
	select {
	case <-ctx.Done():
	case runErr = <-errc:
	}
	logger.Info("ferret shutting down")
	cancel()
	shutCtx, shutCancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer shutCancel()
	_ = httpSrv.Shutdown(shutCtx)
	if metricsSrv != nil {
		_ = metricsSrv.Shutdown(shutCtx)
	}
	wg.Wait()
	emitSystem(audit.TSystemStopped, audit.SevNotice, map[string]any{"version": buildinfo.Version})
	if err := alog.Close(); err != nil {
		logger.Error("closing audit log", "err", err)
	}
	return runErr
}

func showVerificationKey(k string) {
	line := strings.Repeat("=", 78)
	fmt.Fprintf(os.Stderr, `
%s
 FERRET AUDIT SEAL VERIFICATION KEY  (shown exactly once – it is not stored anywhere)

   %s

 Store it offline (password manager / paper). It lets you verify the forward-secure seals
 of the audit log with:  ferret audit verify <bundle|audit.db> --seal-key <key>
 Without it the hash chain and signed checkpoints can still be verified, the seals cannot.
%s

`, line, k, line)
}

// recordingRetention prunes recordings older than retention.recordings_days once a day.
func recordingRetention(ctx context.Context, st *store.Store, rec *recording.Store, logger *slog.Logger) error {
	t := time.NewTimer(10 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
		days := 90
		var v int
		if err := st.GetSetting(ctx, "retention.recordings_days", &v); err == nil && v > 0 {
			days = v
		}
		n, err := rec.Prune(ctx, time.Now().AddDate(0, 0, -days))
		if err != nil {
			logger.Error("recording retention failed", "err", err)
		} else if n > 0 {
			logger.Info("recordings pruned", "count", n, "older_than_days", days)
		}
		t.Reset(24 * time.Hour)
	}
}
