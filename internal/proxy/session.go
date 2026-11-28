// Package proxy bridges SSH channels between a client-facing connection (direct, ProxyJump
// interception or the web terminal) and the upstream connection to the target. Every channel and
// request is re-authorized against the policy, recorded (fail closed) and audited.
package proxy

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/devpatf/ferret/internal/audit"
	"github.com/devpatf/ferret/internal/connector"
	"github.com/devpatf/ferret/internal/core"
	"github.com/devpatf/ferret/internal/ids"
	"github.com/devpatf/ferret/internal/sessions"
)

// Authorizer is the policy engine (*policy.Engine).
type Authorizer interface {
	Authorize(ctx context.Context, q core.AccessQuery) (*core.Decision, error)
	AuthorizeTicket(ctx context.Context, q core.AccessQuery, t *core.Ticket) (*core.Decision, error)
}

// SessionStore is the subset of *store.Store used for session rows.
type SessionStore interface {
	CreateSession(ctx context.Context, x *core.Session) error
	EndSession(ctx context.Context, id, reason string, at time.Time) error
	GetGrant(ctx context.Context, id string) (*core.Grant, error)
}

// Upstream opens the connection to the target (*connector.Connector).
type Upstream interface {
	Connect(ctx context.Context, r connector.Request) (*ssh.Client, error)
}

// Deps are the collaborators of the proxy pipeline.
type Deps struct {
	Store    SessionStore
	Authz    Authorizer
	Audit    audit.Emitter
	Delivery audit.DeliveryGate
	Recorder core.Recorder
	Registry core.SessionRegistry
	Upstream Upstream
	Logger   *slog.Logger
	Now      func() time.Time
}

func (d *Deps) now() time.Time {
	if d.Now != nil {
		return d.Now()
	}
	return time.Now()
}

func (d *Deps) log() *slog.Logger {
	if d.Logger != nil {
		return d.Logger
	}
	return slog.Default()
}

// Params describe a session to start.
type Params struct {
	Identity      *core.Identity
	Ticket        *core.Ticket // set for ticket logins
	Target        *core.Target
	Login         string
	Via           string
	ClientVersion string
	Decision      *core.Decision // allowed connect decision
	Term          string
	Cols, Rows    int
}

// Errors returned by AuthorizeConnect / Begin.
var (
	ErrDeliveryUnhealthy = errors.New("audit delivery to external sinks is lagging; new sessions to this target are refused")
	ErrDenied            = errors.New("access denied")
)

// ActorFor builds the audit actor of an identity.
func ActorFor(id *core.Identity) audit.Actor {
	if id == nil {
		return audit.Actor{Kind: audit.ActorAnonymous}
	}
	a := audit.Actor{Kind: audit.ActorUser, ID: id.UserID, Name: id.UserName, Auth: id.Method, ACR: id.ACR}
	if id.SourceIP.IsValid() {
		a.IP = id.SourceIP.String()
	}
	if id.TicketID != "" {
		a.Kind, a.ID = audit.ActorTicket, id.TicketID
	}
	return a
}

func targetSubject(t *core.Target, login string) *audit.Subject {
	return &audit.Subject{Kind: "target", ID: t.ID, Name: t.Name, Login: login}
}

// Authorize evaluates one action for an identity (ticket identities use AuthorizeTicket).
func (d *Deps) Authorize(ctx context.Context, id *core.Identity, ticket *core.Ticket, t *core.Target, login string, a core.Action, dest string) (*core.Decision, error) {
	q := core.AccessQuery{Identity: id, Target: t, Login: login, Action: a, ForwardDest: dest, Time: d.now()}
	var dec *core.Decision
	var err error
	if ticket != nil {
		dec, err = d.Authz.AuthorizeTicket(ctx, q, ticket)
	} else {
		dec, err = d.Authz.Authorize(ctx, q)
	}
	if err != nil {
		return &core.Decision{Reasons: []string{"policy evaluation failed"}}, err
	}
	if dec == nil {
		return &core.Decision{Reasons: []string{"no decision"}}, nil
	}
	return dec, nil
}

// AuthorizeConnect evaluates ActionConnect and the audit delivery gate. Denials are audited as
// policy.decision. The returned decision is never nil.
func (d *Deps) AuthorizeConnect(ctx context.Context, id *core.Identity, ticket *core.Ticket, t *core.Target, login, via string) (*core.Decision, error) {
	dec, err := d.Authorize(ctx, id, ticket, t, login, core.ActionConnect, "")
	if err == nil && dec.Allowed && dec.RequireAuditDelivery && (d.Delivery == nil || !d.Delivery.DeliveryHealthy()) {
		dec.Allowed = false
		dec.Reasons = []string{ErrDeliveryUnhealthy.Error()}
		err = ErrDeliveryUnhealthy
	}
	if err != nil || !dec.Allowed {
		data := map[string]any{"action": string(core.ActionConnect), "via": via, "policy": dec.Policy, "reasons": dec.Reasons}
		if dec.NeedsApproval != nil {
			data["needs_approval"] = true
		}
		if dec.NeedsMFA {
			data["needs_mfa"] = true
		}
		if _, aerr := d.Audit.Emit(ctx, audit.Event{
			Type: audit.TPolicyDecision, Severity: audit.SevNotice, Actor: ActorFor(id),
			Subject: targetSubject(t, login), Outcome: audit.OutcomeDenied, Data: data,
		}); aerr != nil && err == nil {
			err = aerr
		}
		if err == nil {
			err = ErrDenied
		}
	}
	return dec, err
}

// Session is one running Ferret session: client ↔ Ferret ↔ target. It implements core.LiveSession.
type Session struct {
	deps     *Deps
	p        Params
	info     core.Session
	actor    audit.Actor
	subject  *audit.Subject
	rec      core.Recording
	upstream *ssh.Client
	fanout   *sessions.Fanout

	ctx    context.Context
	cancel context.CancelFunc

	mu         sync.Mutex
	downConn   ssh.Conn
	notifiers  map[notifier]struct{}
	killReason string // internal termination (idle, max, recording/audit failure)
	extReason  string // Terminate() from outside
	remote     map[string]*remoteForward
	finished   bool

	lastInput atomic.Int64 // unix nanos of the last client activity
	agentFwd  atomic.Bool
	wg        sync.WaitGroup
	doneOnce  sync.Once
	done      chan struct{}
}

type notifier interface{ notify(msg string) }

// Begin starts a session: recording, session row, session.started, upstream connection, live
// registry, idle/max-duration watchdog. The decision must be an allowed ActionConnect decision.
func (d *Deps) Begin(ctx context.Context, p Params) (*Session, error) {
	if p.Identity == nil || p.Target == nil || p.Decision == nil || !p.Decision.Allowed {
		return nil, ErrDenied
	}
	if p.Decision.RequireAuditDelivery && (d.Delivery == nil || !d.Delivery.DeliveryHealthy()) {
		return nil, ErrDeliveryUnhealthy
	}
	now := d.now().UTC()
	maxDur := p.Decision.MaxSession
	if p.Decision.GrantID != "" {
		g, err := d.Store.GetGrant(ctx, p.Decision.GrantID)
		if err != nil || !g.ActiveAt(now) {
			return nil, fmt.Errorf("%w: grant no longer valid", ErrDenied)
		}
		if left := g.ValidUntil.Sub(now); maxDur == 0 || left < maxDur {
			maxDur = left
		}
	}
	if p.Decision.MaxSession < 0 || (p.Ticket != nil && maxDur <= 0) {
		return nil, fmt.Errorf("%w: no session time left", ErrDenied)
	}
	cols, rows := p.Cols, p.Rows
	if cols <= 0 || rows <= 0 {
		cols, rows = 80, 24
	}
	id := ids.New(ids.Session)
	sctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	s := &Session{
		deps: d, p: p, actor: ActorFor(p.Identity), subject: targetSubject(p.Target, p.Login),
		fanout: sessions.NewFanout(), ctx: sctx, cancel: cancel, notifiers: map[notifier]struct{}{},
		remote: map[string]*remoteForward{}, done: make(chan struct{}),
	}
	s.info = core.Session{
		ID: id, UserID: p.Identity.UserID, UserName: p.Identity.UserName, TargetID: p.Target.ID, TargetName: p.Target.Name,
		Login: p.Login, ClientVersion: truncate(p.ClientVersion, 255), Via: p.Via, Policy: p.Decision.Policy, StartedAt: now,
	}
	if p.Identity.SourceIP.IsValid() {
		s.info.ClientIP = p.Identity.SourceIP.String()
	}
	s.lastInput.Store(now.UnixNano())

	rec, err := d.Recorder.Start(ctx, core.SessionMeta{
		SessionID: id, UserName: p.Identity.UserName, TargetName: p.Target.Name, Login: p.Login,
		Spec: p.Decision.Recording, StartedAt: now, Cols: cols, Rows: rows, Term: p.Term,
	})
	if err != nil {
		cancel()
		return nil, fmt.Errorf("recording: %w", err)
	}
	s.rec = rec
	s.info.RecordingID = rec.ID()
	if err := d.Store.CreateSession(ctx, &s.info); err != nil {
		_ = rec.Close()
		cancel()
		return nil, fmt.Errorf("session row: %w", err)
	}
	startData := map[string]any{
		"via": p.Via, "policy": p.Decision.Policy, "client": s.info.ClientVersion, "recording": rec.ID(),
		"recording_mode": p.Decision.Recording.Mode,
	}
	if maxDur > 0 {
		startData["max_session"] = maxDur.String()
	}
	if p.Decision.IdleTimeout > 0 {
		startData["idle_timeout"] = p.Decision.IdleTimeout.String()
	}
	if p.Decision.GrantID != "" {
		startData["grant"] = p.Decision.GrantID
	}
	if err := s.audit(audit.TSessionStarted, audit.SevInfo, audit.OutcomeSuccess, startData); err != nil {
		s.abort("audit failure")
		return nil, fmt.Errorf("audit: %w", err)
	}
	if p.Decision.GrantID != "" {
		if err := s.audit(audit.TGrantUsed, audit.SevInfo, audit.OutcomeSuccess, map[string]any{"grant": p.Decision.GrantID}); err != nil {
			s.abort("audit failure")
			return nil, fmt.Errorf("audit: %w", err)
		}
	}
	up, err := d.Upstream.Connect(ctx, connector.Request{
		Target: p.Target, Login: p.Login, SessionID: id, Permissions: p.Decision.Permissions, Actor: s.actor,
	})
	if err != nil {
		s.abort("target connection failed: " + err.Error())
		return nil, err
	}
	s.upstream = up
	if d.Registry != nil {
		d.Registry.Register(s)
	}
	go s.watchdog(maxDur, p.Decision.IdleTimeout)
	go func() {
		// The target closing the connection ends the session.
		_ = up.Wait()
		s.closeTransport()
	}()
	return s, nil
}

// abort ends a session that never became live.
func (s *Session) abort(reason string) {
	s.mu.Lock()
	s.finished = true
	s.mu.Unlock()
	s.cancel()
	_ = s.rec.Close()
	_ = s.deps.Store.EndSession(context.WithoutCancel(s.ctx), s.info.ID, reason, s.deps.now())
	if err := s.audit(audit.TSessionEnded, audit.SevNotice, audit.OutcomeFailure, map[string]any{"reason": reason}); err != nil {
		s.deps.log().Error("audit session.ended", "session", s.info.ID, "err", err)
	}
}

// ID returns the session id.
func (s *Session) ID() string { return s.info.ID }

// Info implements core.LiveSession.
func (s *Session) Info() core.Session { return s.info }

// Subscribe implements core.LiveSession (live output for watchers).
func (s *Session) Subscribe() (<-chan []byte, func()) { return s.fanout.Subscribe() }

// Terminate implements core.LiveSession: the reason is written to the user's terminal and the
// session is closed. Auditing session.terminated is the caller's job.
func (s *Session) Terminate(reason string) error {
	s.mu.Lock()
	if s.finished {
		s.mu.Unlock()
		return errors.New("session already ended")
	}
	if s.extReason == "" && s.killReason == "" {
		s.extReason = reason
	}
	s.mu.Unlock()
	s.shutdown(reason)
	return nil
}

// kill terminates the session for an internal reason (audited as session.terminated).
func (s *Session) kill(reason string) {
	s.mu.Lock()
	if s.killReason == "" && s.extReason == "" {
		s.killReason = reason
	}
	s.mu.Unlock()
	s.shutdown(reason)
}

func (s *Session) shutdown(reason string) {
	msg := "\r\n[ferret] Session terminated: " + sanitizeLine(reason) + "\r\n"
	s.mu.Lock()
	ns := make([]notifier, 0, len(s.notifiers))
	for n := range s.notifiers {
		ns = append(ns, n)
	}
	s.mu.Unlock()
	var wg sync.WaitGroup
	for _, n := range ns {
		wg.Add(1)
		go func() { defer wg.Done(); n.notify(msg) }()
	}
	waitTimeout(&wg, 2*time.Second)
	s.closeTransport()
}

// closeTransport closes both sides; Serve/terminal then finish the session.
func (s *Session) closeTransport() {
	s.cancel()
	s.mu.Lock()
	dc := s.downConn
	s.mu.Unlock()
	if dc != nil {
		_ = dc.Close()
	}
	if s.upstream != nil {
		_ = s.upstream.Close()
	}
	s.doneOnce.Do(func() { close(s.done) })
}

// Done is closed once the session is shutting down.
func (s *Session) Done() <-chan struct{} { return s.done }

func (s *Session) addNotifier(n notifier) {
	s.mu.Lock()
	s.notifiers[n] = struct{}{}
	s.mu.Unlock()
}

func (s *Session) removeNotifier(n notifier) {
	s.mu.Lock()
	delete(s.notifiers, n)
	s.mu.Unlock()
}

// finish writes the end of the session (exactly once): recording sealed, session row closed,
// session.ended or session.terminated emitted, live registry entry removed.
func (s *Session) finish(defaultReason string) {
	s.mu.Lock()
	if s.finished {
		s.mu.Unlock()
		return
	}
	s.finished = true
	kill, ext := s.killReason, s.extReason
	forwards := make([]*remoteForward, 0, len(s.remote))
	for _, f := range s.remote {
		forwards = append(forwards, f)
	}
	s.remote = map[string]*remoteForward{}
	s.mu.Unlock()
	s.closeTransport()
	s.wg.Wait()
	for _, f := range forwards {
		s.remoteClosed(f, "session ended")
	}
	if s.deps.Registry != nil {
		s.deps.Registry.Unregister(s.info.ID)
	}
	s.fanout.Close()
	recErr := s.rec.Close()
	reason := defaultReason
	typ, sev := audit.TSessionEnded, audit.SevInfo
	data := map[string]any{"duration_s": int64(s.deps.now().Sub(s.info.StartedAt).Seconds())}
	switch {
	case kill != "":
		reason, typ, sev = kill, audit.TSessionTerminated, audit.SevNotice
		data["by"] = "system"
	case ext != "":
		reason = "terminated: " + ext
		data["terminated"] = true
	}
	data["reason"] = reason
	if recErr != nil {
		data["recording_error"] = recErr.Error()
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(s.ctx), 10*time.Second)
	defer cancel()
	if err := s.deps.Store.EndSession(ctx, s.info.ID, reason, s.deps.now()); err != nil {
		s.deps.log().Error("end session row", "session", s.info.ID, "err", err)
	}
	if err := s.auditCtx(ctx, typ, sev, audit.OutcomeSuccess, data); err != nil {
		s.deps.log().Error("audit session end", "session", s.info.ID, "err", err)
	}
}

func (s *Session) watchdog(maxDur, idle time.Duration) {
	var maxC <-chan time.Time
	if maxDur > 0 {
		t := time.NewTimer(maxDur)
		defer t.Stop()
		maxC = t.C
	}
	var tick <-chan time.Time
	if idle > 0 {
		iv := min(max(idle/10, 10*time.Millisecond), 30*time.Second)
		tk := time.NewTicker(iv)
		defer tk.Stop()
		tick = tk.C
	}
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-maxC:
			s.kill("maximum session duration reached")
			return
		case <-tick:
			last := time.Unix(0, s.lastInput.Load())
			if s.deps.now().Sub(last) >= idle {
				s.kill("idle timeout")
				return
			}
		}
	}
}

func (s *Session) touch() { s.lastInput.Store(s.deps.now().UnixNano()) }

// audit emits a session-scoped event.
func (s *Session) audit(typ, sev, outcome string, data map[string]any) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(s.ctx), 10*time.Second)
	defer cancel()
	return s.auditCtx(ctx, typ, sev, outcome, data)
}

func (s *Session) auditCtx(ctx context.Context, typ, sev, outcome string, data map[string]any) error {
	_, err := s.deps.Audit.Emit(ctx, audit.Event{
		Type: typ, Severity: sev, Actor: s.actor, Subject: s.subject, Session: s.info.ID, Outcome: outcome, Data: data,
	})
	return err
}

// event records a session event in the recording side track and the audit log. Any failure
// terminates the session (fail closed) and is returned.
func (s *Session) event(typ, sev, outcome string, data map[string]any) error {
	if err := s.rec.Event(typ, withOutcome(data, outcome)); err != nil {
		s.kill("recording failure")
		return err
	}
	if err := s.audit(typ, sev, outcome, data); err != nil {
		s.kill("audit failure")
		return err
	}
	return nil
}

func withOutcome(data map[string]any, outcome string) map[string]any {
	out := make(map[string]any, len(data)+1)
	for k, v := range data {
		out[k] = v
	}
	out["outcome"] = outcome
	return out
}

// authorize re-evaluates the policy for one channel or request.
func (s *Session) authorize(a core.Action, dest string) *core.Decision {
	dec, err := s.deps.Authorize(s.ctx, s.p.Identity, s.p.Ticket, s.p.Target, s.p.Login, a, dest)
	if err != nil {
		dec.Allowed = false
		dec.Reasons = append(dec.Reasons, err.Error())
	}
	return dec
}

// deny audits a refused channel or request.
func (s *Session) deny(kind string, dec *core.Decision, extra map[string]any) {
	data := map[string]any{"kind": kind}
	if dec != nil {
		data["policy"] = dec.Policy
		data["reasons"] = dec.Reasons
	}
	for k, v := range extra {
		data[k] = v
	}
	_ = s.event(audit.TChannelDenied, audit.SevNotice, audit.OutcomeDenied, data)
}

func (s *Session) recordingFull() bool { return s.p.Decision.Recording.Mode != core.RecordMetadata }

func waitTimeout(wg *sync.WaitGroup, d time.Duration) {
	c := make(chan struct{})
	go func() { wg.Wait(); close(c) }()
	select {
	case <-c:
	case <-time.After(d):
	}
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// sanitizeLine removes control characters from text shown in a terminal.
func sanitizeLine(s string) string {
	s = truncate(s, 512)
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
}
