package sshd

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/devpatf/ferret/internal/audit"
	"github.com/devpatf/ferret/internal/core"
	"github.com/devpatf/ferret/internal/policy"
	"github.com/devpatf/ferret/internal/proxy"
	"github.com/devpatf/ferret/internal/store"
)

// afterAuth dispatches an authenticated outer connection: direct session, denial message or
// no-target mode (picker / pure ProxyJump).
func (s *Server) afterAuth(ctx context.Context, sc *ssh.ServerConn, chans <-chan ssh.NewChannel, reqs <-chan *ssh.Request, st *connState) {
	st.mu.Lock()
	id, ticket, authUser := st.id, st.ticket, st.authUser
	st.mu.Unlock()
	if id == nil || sc.User() != authUser {
		return
	}
	u, err := ParseUsername(sc.User(), s.cfg.JumpSuffix)
	if err != nil {
		return
	}
	if ticket != nil {
		t, err := s.o.Store.GetTarget(ctx, ticket.TargetID)
		if err != nil {
			s.serveDenied(sc, chans, reqs, "Ferret: the ticket's target is no longer available.")
			return
		}
		s.direct(ctx, sc, chans, reqs, st, t, ticket.Login)
		return
	}
	if u.Target != "" {
		t, err := s.o.Store.GetTargetByName(ctx, u.Target)
		switch {
		case err == nil:
			s.direct(ctx, sc, chans, reqs, st, t, u.Login)
			return
		case !errors.Is(err, store.ErrNotFound):
			s.serveDenied(sc, chans, reqs, "Ferret: internal error, try again later.")
			return
		case u.Explicit:
			s.denyEvent(ctx, id, &core.Target{Name: u.Target}, u.Login, core.ViaDirect, "unknown target")
			s.serveDenied(sc, chans, reqs, fmt.Sprintf("Ferret: access to %s@%s denied (unknown target or no access).", u.Login, u.Target))
			return
		}
	}
	s.serveNoTarget(ctx, sc, chans, reqs, st)
}

// startSession authorizes ActionConnect and starts a proxy session. On failure it returns a
// message for the user.
func (s *Server) startSession(ctx context.Context, st *connState, t *core.Target, requestedLogin, via, clientVersion string, confirmed bool, p proxy.Params) (*proxy.Session, string) {
	st.mu.Lock()
	id, ticket := st.id, st.ticket
	st.mu.Unlock()
	login, err := s.resolveLogin(ctx, id, ticket, t, requestedLogin)
	if err != nil {
		s.denyEvent(ctx, id, t, requestedLogin, via, "no login: "+err.Error())
		return nil, fmt.Sprintf("Ferret: no login given and no default login for %s. Use ssh -l <login>@%s %s", t.Name, t.Name, s.cfg.SSHHost())
	}
	dec, err := s.deps.AuthorizeConnect(ctx, id, ticket, t, login, via)
	if err != nil || !dec.Allowed {
		return nil, s.denyMessage(dec, err, t, login)
	}
	if dec.RequireConfirm && ticket == nil && !confirmed {
		s.denyEvent(ctx, id, t, login, via, "per-connection confirmation required")
		return nil, fmt.Sprintf("Ferret: access to %s@%s requires a confirmation in the browser; connect again with keyboard-interactive authentication enabled.", login, t.Name)
	}
	if dec.DisallowBrowserLogin && id.Method == core.AuthBrowser {
		s.denyEvent(ctx, id, t, login, via, "browser login not allowed for this target")
		return nil, fmt.Sprintf("Ferret: %s does not accept browser logins. Use a registered key or a certificate from `ferret login`.", t.Name)
	}
	st.mu.Lock()
	st.sessions++
	n := st.sessions
	st.mu.Unlock()
	if ticket != nil && n > 1 {
		s.denyEvent(ctx, id, t, login, via, "ticket already used on this connection")
		return nil, "Ferret: a ticket allows a single session per login."
	}
	p.Identity, p.Ticket, p.Target, p.Login, p.Via, p.ClientVersion, p.Decision = id, ticket, t, login, via, clientVersion, dec
	sess, err := s.deps.Begin(ctx, p)
	if err != nil {
		s.log.Warn("session start failed", "target", t.Name, "err", err)
		if errors.Is(err, proxy.ErrDeliveryUnhealthy) {
			return nil, "Ferret: " + err.Error()
		}
		return nil, fmt.Sprintf("Ferret: could not connect to %s: %s", t.Name, userError(err))
	}
	return sess, ""
}

// userError hides internal details but keeps the actionable part.
func userError(err error) string {
	msg := err.Error()
	switch {
	case strings.Contains(msg, "host key"):
		return "the target's host key could not be verified (ask an administrator)"
	case strings.Contains(msg, "unable to authenticate"):
		return "the target refused Ferret's credentials (ask an administrator)"
	case errors.Is(err, proxy.ErrDenied):
		return "access denied"
	}
	return "connection failed"
}

func (s *Server) denyMessage(dec *core.Decision, err error, t *core.Target, login string) string {
	switch {
	case errors.Is(err, proxy.ErrDeliveryUnhealthy):
		return fmt.Sprintf("Ferret: access to %s@%s is temporarily unavailable: %s", login, t.Name, proxy.ErrDeliveryUnhealthy.Error())
	case dec != nil && dec.NeedsApproval != nil:
		return fmt.Sprintf("Access to %s@%s requires approval. Request it with: ferret request %s --login %s --for 2h --reason \"…\"\nPortal: %s/targets",
			login, t.Name, t.Name, login, strings.TrimSuffix(s.cfg.PublicURL, "/"))
	case dec != nil && dec.NeedsMFA:
		return fmt.Sprintf("Access to %s@%s requires a stronger authentication (MFA). Log in with `ferret login` using MFA and try again.", login, t.Name)
	case err != nil && !errors.Is(err, proxy.ErrDenied):
		return "Ferret: internal error, try again later."
	}
	msg := fmt.Sprintf("Ferret: access to %s@%s denied.", login, t.Name)
	if dec != nil && len(dec.Reasons) > 0 {
		msg += " " + strings.Join(dec.Reasons, "; ")
	}
	return msg
}

// denyEvent audits a refusal that happens outside the policy engine.
func (s *Server) denyEvent(ctx context.Context, id *core.Identity, t *core.Target, login, via, reason string) {
	_, _ = s.o.Audit.Emit(ctx, audit.Event{
		Type: audit.TPolicyDecision, Severity: audit.SevNotice, Outcome: audit.OutcomeDenied, Actor: proxy.ActorFor(id),
		Subject: &audit.Subject{Kind: "target", ID: t.ID, Name: t.Name, Login: login},
		Data:    map[string]any{"action": string(core.ActionConnect), "via": via, "reasons": []string{reason}},
	})
}

func (s *Server) direct(ctx context.Context, sc *ssh.ServerConn, chans <-chan ssh.NewChannel, reqs <-chan *ssh.Request, st *connState, t *core.Target, login string) {
	st.mu.Lock()
	confirmed := st.confirmed
	st.mu.Unlock()
	sess, msg := s.startSession(ctx, st, t, login, core.ViaDirect, sanitize(string(sc.ClientVersion()), 255), confirmed, proxy.Params{})
	if sess == nil {
		s.serveDenied(sc, chans, reqs, msg)
		return
	}
	sess.Serve(sc, chans, reqs, s.interceptHook(ctx, sc, st))
}

// interceptHook takes over direct-tcpip channels to "<target><suffix>:22".
func (s *Server) interceptHook(ctx context.Context, sc *ssh.ServerConn, st *connState) proxy.ChannelHook {
	return func(nc ssh.NewChannel) bool {
		name, ok := s.icpt.MatchChannel(nc)
		if !ok {
			return false
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.icpt.Serve(ctx, nc, name, sc.RemoteAddr(), &innerHandler{s: s, st: st, clientVersion: sanitize(string(sc.ClientVersion()), 255)})
		}()
		return true
	}
}

// serveNoTarget handles an outer connection without a target: the target picker for
// interactive shells and ProxyJump interception; everything else is refused.
func (s *Server) serveNoTarget(ctx context.Context, sc *ssh.ServerConn, chans <-chan ssh.NewChannel, reqs <-chan *ssh.Request, st *connState) {
	go func() {
		for r := range reqs {
			if r.WantReply {
				_ = r.Reply(false, nil)
			}
		}
	}()
	hook := s.interceptHook(ctx, sc, st)
	var picking sync.Mutex
	var wg sync.WaitGroup
	defer wg.Wait()
	for nc := range chans {
		if hook(nc) {
			continue
		}
		switch nc.ChannelType() {
		case "session":
			if !picking.TryLock() {
				_ = nc.Reject(ssh.Prohibited, "only one session per connection without a target")
				continue
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer picking.Unlock()
				s.picker(ctx, sc, nc, st)
			}()
		default:
			s.channelDeniedNoSession(ctx, st, nc.ChannelType(), "no target selected")
			_ = nc.Reject(ssh.Prohibited, "no target selected; use ssh -l <login>@<target> or ProxyJump to <target>"+s.cfg.JumpSuffix)
		}
	}
}

func (s *Server) channelDeniedNoSession(ctx context.Context, st *connState, kind, reason string) {
	st.mu.Lock()
	id := st.id
	st.mu.Unlock()
	_, _ = s.o.Audit.Emit(ctx, audit.Event{
		Type: audit.TChannelDenied, Severity: audit.SevNotice, Outcome: audit.OutcomeDenied, Actor: proxy.ActorFor(id),
		Data: map[string]any{"kind": sanitize(kind, 64), "reason": reason},
	})
}

// serveDenied shows msg on the first session channel and disconnects.
func (s *Server) serveDenied(conn ssh.Conn, chans <-chan ssh.NewChannel, reqs <-chan *ssh.Request, msg string) {
	go ssh.DiscardRequests(reqs)
	timer := time.AfterFunc(30*time.Second, func() { conn.Close() })
	defer timer.Stop()
	text := strings.ReplaceAll(strings.TrimRight(msg, "\n"), "\n", "\r\n") + "\r\n"
	first, _, _ := strings.Cut(msg, "\n")
	for nc := range chans {
		if nc.ChannelType() != "session" {
			_ = nc.Reject(ssh.Prohibited, first)
			continue
		}
		ch, creqs, err := nc.Accept()
		if err != nil {
			continue
		}
		go func() {
			defer conn.Close()
			for req := range creqs {
				switch req.Type {
				case "pty-req", "env":
					reply(req, true)
				case "shell", "exec", "subsystem":
					reply(req, true)
					_, _ = ch.Stderr().Write([]byte(text))
					_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{1}))
					_ = ch.CloseWrite()
					_ = ch.Close()
					return
				default:
					reply(req, false)
				}
			}
		}()
	}
}

func reply(req *ssh.Request, ok bool) {
	if req.WantReply {
		_ = req.Reply(ok, nil)
	}
}

// ---------- ProxyJump inner connections ----------

// innerHandler implements intercept.Handler for one intercepted channel.
type innerHandler struct {
	s             *Server
	st            *connState
	clientVersion string

	mu      sync.Mutex
	target  *core.Target
	login   string
	confirm *confirmState
}

func (h *innerHandler) InnerAuth(cm ssh.ConnMetadata, name string, extend func(time.Time)) (*ssh.Permissions, error) {
	s, st := h.s, h.st
	st.mu.Lock()
	id, ticket := st.id, st.ticket
	st.mu.Unlock()
	login := cm.User()
	if id == nil || !policy.ValidLogin(login) {
		return nil, &ssh.BannerError{Err: errAuth, Message: "Ferret: invalid login. Use ssh <login>@" + name + s.cfg.JumpSuffix + "\r\n"}
	}
	t, err := s.o.Store.GetTargetByName(st.ctx, name)
	if err != nil {
		s.denyEvent(st.ctx, id, &core.Target{Name: name}, login, core.ViaJump, "unknown target")
		return nil, &ssh.BannerError{Err: errAuth, Message: fmt.Sprintf("Ferret: access to %s@%s denied (unknown target or no access).\r\n", login, name)}
	}
	dec, err := s.deps.AuthorizeConnect(st.ctx, id, ticket, t, login, core.ViaJump)
	if err != nil || !dec.Allowed {
		return nil, &ssh.BannerError{Err: errAuth, Message: strings.ReplaceAll(s.denyMessage(dec, err, t, login), "\n", "\r\n") + "\r\n"}
	}
	if dec.DisallowBrowserLogin && id.Method == core.AuthBrowser {
		s.denyEvent(st.ctx, id, t, login, core.ViaJump, "browser login not allowed for this target")
		return nil, &ssh.BannerError{Err: errAuth, Message: fmt.Sprintf("Ferret: %s does not accept browser logins. Use a registered key or a certificate from `ferret login`.\r\n", t.Name)}
	}
	h.mu.Lock()
	h.target, h.login = t, login
	h.mu.Unlock()
	if dec.RequireConfirm && ticket == nil {
		cs := &confirmState{st: st, target: t.Name, login: login, via: core.ViaJump, setDeadline: extend}
		h.mu.Lock()
		h.confirm = cs
		h.mu.Unlock()
		return nil, &ssh.PartialSuccessError{Next: ssh.ServerAuthCallbacks{KeyboardInteractiveCallback: cs.confirm}}
	}
	return &ssh.Permissions{}, nil
}

func (h *innerHandler) ServeInner(ctx context.Context, conn *ssh.ServerConn, chans <-chan ssh.NewChannel, reqs <-chan *ssh.Request, name string) {
	h.mu.Lock()
	t, login, cs := h.target, h.login, h.confirm
	h.mu.Unlock()
	if t == nil || conn.User() != login {
		return
	}
	confirmed := false
	if cs != nil {
		h.st.mu.Lock()
		confirmed = cs.done
		h.st.mu.Unlock()
	}
	sess, msg := h.s.startSession(ctx, h.st, t, login, core.ViaJump, h.clientVersion, confirmed, proxy.Params{})
	if sess == nil {
		h.s.serveDenied(conn, chans, reqs, msg)
		return
	}
	sess.Serve(conn, chans, reqs, nil)
}
