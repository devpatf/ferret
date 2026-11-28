package sshd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/devpatf/ferret/internal/audit"
	"github.com/devpatf/ferret/internal/ca"
	"github.com/devpatf/ferret/internal/core"
	"github.com/devpatf/ferret/internal/ids"
	"github.com/devpatf/ferret/internal/policy"
	"github.com/devpatf/ferret/internal/proxy"
	"github.com/devpatf/ferret/internal/store"
)

// connState is the per-connection authentication state. The auth callbacks run sequentially in
// the handshake goroutine; fields are read by other goroutines only after the handshake.
type connState struct {
	srv      *Server
	raw      net.Conn
	ip       netip.Addr
	src      netip.Addr // sourceKey(ip): the unit of all per-source limits
	ctx      context.Context
	deadline time.Time // handshake deadline without a pending browser login

	mu        sync.Mutex
	authUser  string // SSH user name the identity was established for
	id        *core.Identity
	ticket    *core.Ticket
	confirmed bool
	sessions  int

	attempts    int
	unknownKeys int
	failEvents  int
	reported    map[string]bool
}

var (
	errAuth        = errors.New("authentication failed")
	errRateLimited = errors.New("too many failed attempts, try again later")
)

func (st *connState) clientVersion(conn ssh.ConnMetadata) string {
	return sanitize(string(conn.ClientVersion()), 128)
}

// sanitize bounds and cleans attacker-controlled strings before they go into events.
func sanitize(s string, n int) string {
	if len(s) > n {
		s = s[:n]
	}
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return '?'
		}
		return r
	}, strings.ToValidUTF8(s, "?"))
}

// fail audits a failed authentication step and feeds the per-source rate limiter. The per-user
// lockout is fed separately (failProven): a failure only counts against a user once the client
// proved possession of one of the user's credentials, otherwise anybody who knows a user's public
// key (or an expired / SSO-stale one) could lock the user out of every login path.
func (st *connState) fail(conn ssh.ConnMetadata, method, reason string, user *core.User, extra map[string]any) {
	st.failEvents++
	s := st.srv
	actor := audit.Actor{Kind: audit.ActorAnonymous, IP: st.ip.String(), Auth: method}
	if user != nil {
		actor.Kind, actor.ID, actor.Name = audit.ActorUser, user.ID, user.Name
	}
	data := map[string]any{"method": method, "reason": reason, "transport": "ssh"}
	if conn != nil {
		data["username"] = sanitize(conn.User(), 320)
		data["client"] = st.clientVersion(conn)
	}
	for k, v := range extra {
		data[k] = v
	}
	s.ipLim.fail(st.src.String())
	if _, err := s.o.Audit.Emit(st.ctx, audit.Event{
		Type: audit.TAuthFailure, Severity: audit.SevNotice, Actor: actor, Outcome: audit.OutcomeFailure, Data: data,
	}); err != nil {
		s.log.Error("audit auth.failure", "err", err)
	}
}

// failProven is fail for a client that proved possession of the user's key (valid signature):
// it also counts against the user's lockout.
func (st *connState) failProven(conn ssh.ConnMetadata, method, reason string, user *core.User, extra map[string]any) {
	if user != nil {
		st.srv.userLim.fail(user.ID)
	}
	st.fail(conn, method, reason, user, extra)
}

// connFailed is called when the handshake ended without success.
func (st *connState) connFailed() {
	if st.id != nil || st.failEvents > 0 || (st.attempts == 0 && st.unknownKeys == 0) {
		return
	}
	st.fail(nil, "none", "no accepted credentials", nil, map[string]any{"unknown_keys": st.unknownKeys})
}

func (st *connState) banner(conn ssh.ConnMetadata) string {
	var b string
	if err := st.srv.o.Store.GetSetting(st.ctx, "ssh.banner", &b); err == nil && b != "" {
		return b
	}
	return st.srv.cfg.Banner
}

func (st *connState) username(conn ssh.ConnMetadata) (Username, error) {
	return ParseUsername(conn.User(), st.srv.cfg.JumpSuffix)
}

// ---------- public keys and user certificates ----------

type keyResult struct {
	user   *core.User
	method string
	fp     string
	serial uint64
	keyID  string
	acr    string
	amr    []string
	crit   map[string]string
}

var errUnknownKey = errors.New("unknown key")

// checkKey validates a registered public key or a Ferret user certificate.
func (st *connState) checkKey(key ssh.PublicKey) (*keyResult, error) {
	s := st.srv
	ctx, cancel := context.WithTimeout(st.ctx, 10*time.Second)
	defer cancel()
	now := s.now()
	if cert, ok := key.(*ssh.Certificate); ok {
		if cert.CertType != ssh.UserCert || !s.o.CA.IsUserAuthority(cert.SignatureKey) {
			return nil, errUnknownKey
		}
		uid, serial, ok := ca.ParseUserKeyID(cert.KeyId)
		if !ok || serial != cert.Serial {
			return nil, errors.New("malformed certificate key id")
		}
		res := &keyResult{method: core.AuthCert, fp: ssh.FingerprintSHA256(cert.Key), serial: cert.Serial,
			acr: cert.Extensions[ca.ExtACR], crit: cert.CriticalOptions}
		if amr := cert.Extensions[ca.ExtAMR]; amr != "" {
			res.amr = strings.Split(amr, ",")
		}
		u, err := s.o.Store.GetUser(ctx, uid)
		if err != nil {
			return nil, errors.New("certificate for unknown user")
		}
		res.user = u
		checker := &ssh.CertChecker{
			SupportedCriticalOptions: []string{"source-address"},
			Clock:                    s.now,
			IsRevoked:                func(c *ssh.Certificate) bool { return s.o.CA.Revoked(c.Serial) },
		}
		if err := checker.CheckCert(uid, cert); err != nil {
			return res, fmt.Errorf("certificate rejected: %w", err)
		}
		if src, ok := cert.CriticalOptions["source-address"]; ok && !sourceAllowed(src, st.ip) {
			return res, errors.New("certificate not valid from this source address")
		}
		if !u.Active() {
			return res, errors.New("user disabled")
		}
		return res, nil
	}
	fp := ssh.FingerprintSHA256(key)
	k, err := s.o.Store.GetSSHKeyByFingerprint(ctx, fp)
	if errors.Is(err, store.ErrNotFound) {
		return nil, errUnknownKey
	}
	if err != nil {
		return nil, errors.New("key lookup failed")
	}
	stored, _, _, _, err := ssh.ParseAuthorizedKey([]byte(k.PublicKey))
	if err != nil || !bytes.Equal(stored.Marshal(), key.Marshal()) {
		return nil, errUnknownKey
	}
	res := &keyResult{method: core.AuthPublicKey, fp: fp, keyID: k.ID}
	u, err := s.o.Store.GetUser(ctx, k.UserID)
	if err != nil {
		return nil, errors.New("key of unknown user")
	}
	res.user = u
	if !u.Active() {
		return res, errors.New("user disabled")
	}
	if k.ExpiresAt != nil && !now.Before(*k.ExpiresAt) {
		return res, errors.New("key expired")
	}
	if k.SSOFreshnessDays > 0 {
		limit := time.Duration(k.SSOFreshnessDays) * 24 * time.Hour
		if u.LastSSOAt == nil || now.Sub(*u.LastSSOAt) > limit {
			return res, &freshnessError{days: k.SSOFreshnessDays}
		}
	}
	return res, nil
}

type freshnessError struct{ days int }

func (e *freshnessError) Error() string {
	return fmt.Sprintf("key requires an SSO login within the last %d days", e.days)
}

func sourceAllowed(list string, ip netip.Addr) bool {
	for _, p := range strings.Split(list, ",") {
		p = strings.TrimSpace(p)
		if pr, err := netip.ParsePrefix(p); err == nil && pr.Contains(ip) {
			return true
		}
		if a, err := netip.ParseAddr(p); err == nil && a.Unmap() == ip {
			return true
		}
	}
	return false
}

// publicKey is called for key queries and before signature verification. It must not establish
// an identity: that only happens in verifiedPublicKey.
func (st *connState) publicKey(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
	st.attempts++
	if st.srv.ipLim.blocked(st.src.String()) {
		return nil, errRateLimited
	}
	if _, err := st.username(conn); err != nil {
		return nil, st.usernameError(conn)
	}
	res, err := st.checkKey(key)
	if errors.Is(err, errUnknownKey) {
		st.unknownKeys++
		return nil, errAuth
	}
	if err == nil && st.srv.userLim.blocked(res.user.ID) {
		err = errRateLimited
	}
	if err != nil {
		var u *core.User
		fp := ""
		if res != nil {
			u, fp = res.user, res.fp
		}
		if !st.reported[fp] {
			st.reported[fp] = true
			st.fail(conn, methodOf(key), err.Error(), u, map[string]any{"key_fp": fp})
			var fe *freshnessError
			if errors.As(err, &fe) {
				return nil, &ssh.BannerError{Err: err, Message: fmt.Sprintf(
					"Ferret: this key requires an SSO login within the last %d days. Log in at %s and try again.\r\n", fe.days, st.srv.cfg.PublicURL)}
			}
		}
		return nil, errAuth
	}
	// CriticalOptions make x/crypto enforce source-address before the client signs.
	return &ssh.Permissions{CriticalOptions: res.crit, Extensions: map[string]string{"ferret-user": res.user.ID}}, nil
}

func methodOf(key ssh.PublicKey) string {
	if _, ok := key.(*ssh.Certificate); ok {
		return core.AuthCert
	}
	return core.AuthPublicKey
}

// verifiedPublicKey runs after the client proved possession of the key.
func (st *connState) verifiedPublicKey(conn ssh.ConnMetadata, key ssh.PublicKey, _ *ssh.Permissions, _ string) (*ssh.Permissions, error) {
	res, err := st.checkKey(key) // re-check: state may have changed since the query
	if err != nil {
		var u *core.User
		if res != nil {
			u = res.user
		}
		st.failProven(conn, methodOf(key), err.Error(), u, nil)
		return nil, errAuth
	}
	id, err := st.srv.o.Store.IdentityFor(st.ctx, res.user, res.method)
	if err != nil {
		st.fail(conn, res.method, "identity lookup failed", res.user, nil)
		return nil, errAuth
	}
	id.SourceIP, id.KeyFP, id.CertSerial, id.ACR, id.AMR, id.AuthTime = st.ip, res.fp, res.serial, res.acr, res.amr, st.srv.now().UTC()
	if res.keyID != "" {
		st.srv.o.Store.TouchSSHKey(st.ctx, res.keyID)
	}
	perms, err := st.firstFactor(conn, id, nil)
	if err == nil && perms != nil {
		perms.CriticalOptions = res.crit
	}
	return perms, err
}

func (st *connState) usernameError(conn ssh.ConnMetadata) error {
	key := "username:" + conn.User()
	if !st.reported[key] {
		st.reported[key] = true
		st.fail(conn, "none", "invalid user name", nil, nil)
		return &ssh.BannerError{Err: errUsername, Message: "Ferret: invalid user name. Use ssh -l <login>@<target> " + st.srv.cfg.SSHHost() + "\r\n"}
	}
	return errUsername
}

// ---------- keyboard-interactive: browser confirmation and tickets ----------

func (st *connState) keyboardInteractive(conn ssh.ConnMetadata, client ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
	st.attempts++
	s := st.srv
	if s.ipLim.blocked(st.src.String()) {
		return nil, errRateLimited
	}
	u, err := st.username(conn)
	if err != nil {
		return nil, st.usernameError(conn)
	}
	browser := s.o.Approvals != nil && s.settingBool(st.ctx, "security.browser_login", true)
	var appr *core.LoginApproval
	instruction, question := "", "Ticket code: "
	if browser {
		var release func()
		if appr, release = st.beginApproval(conn, u); appr != nil {
			defer release()
		}
	}
	approved := false
	if appr != nil {
		defer func() {
			if !approved {
				s.o.Approvals.Cancel(appr.ID)
				// back to the normal handshake deadline (with a moment to deliver the failure)
				_ = st.raw.SetDeadline(maxTime(st.deadline, s.now().Add(5*time.Second)))
			}
		}()
		// Only a connection holding a pending-approval slot may wait this long.
		_ = st.raw.SetDeadline(appr.ExpiresAt.Add(30 * time.Second))
		_, _ = s.o.Audit.Emit(st.ctx, audit.Event{
			Type: audit.TAuthAttempt, Severity: audit.SevInfo, Outcome: audit.OutcomePending,
			Actor: audit.Actor{Kind: audit.ActorAnonymous, IP: st.ip.String(), Auth: core.AuthBrowser},
			Data:  map[string]any{"method": core.AuthBrowser, "approval": appr.ID, "username": sanitize(conn.User(), 320), "client": st.clientVersion(conn), "transport": "ssh"},
		})
		instruction = approvalText("Confirm this login in your browser:", appr, s.now())
		question = "Press Enter once confirmed (or type a ticket code): "
	}
	answers, err := client("Ferret login", instruction, []string{question}, []bool{false})
	if err != nil {
		return nil, err
	}
	if len(answers) != 1 {
		st.fail(conn, "keyboard-interactive", "bad response", nil, nil)
		return nil, errAuth
	}
	answer := strings.TrimSpace(answers[0])
	if answer != "" {
		return st.ticketLogin(conn, u, answer)
	}
	if appr == nil {
		st.fail(conn, core.AuthTicket, "empty ticket code", nil, nil)
		return nil, errAuth
	}
	wctx, cancel := context.WithDeadline(st.ctx, appr.ExpiresAt)
	approver, err := s.o.Approvals.Wait(wctx, appr.ID)
	cancel()
	if err == nil && approver != nil && approver.UserID != "" {
		approved = true
	}
	if err != nil || approver == nil || approver.UserID == "" {
		reason := "browser confirmation denied or expired"
		st.fail(conn, core.AuthBrowser, reason, nil, map[string]any{"approval": appr.ID})
		return nil, &ssh.BannerError{Err: errAuth, Message: "Ferret: " + reason + ".\r\n"}
	}
	user, err := s.o.Store.GetUser(st.ctx, approver.UserID)
	if err != nil || !user.Active() {
		st.fail(conn, core.AuthBrowser, "approving user inactive", user, map[string]any{"approval": appr.ID})
		return nil, errAuth
	}
	if s.userLim.blocked(user.ID) {
		st.fail(conn, core.AuthBrowser, errRateLimited.Error(), user, nil)
		return nil, errRateLimited
	}
	id, err := s.o.Store.IdentityFor(st.ctx, user, core.AuthBrowser)
	if err != nil {
		st.fail(conn, core.AuthBrowser, "identity lookup failed", user, nil)
		return nil, errAuth
	}
	id.SourceIP, id.ACR, id.AMR, id.AuthTime = st.ip, approver.ACR, approver.AMR, s.now().UTC()
	return st.firstFactor(conn, id, nil)
}

// beginApproval starts a browser login if the source and the server still have budget for it:
// a rate per source /64 and in total (approval.created and auth.attempt are audited per login)
// and a small number of concurrently pending logins per source /64 and in total (each one keeps
// an unauthenticated connection open for the approval's lifetime). Without budget the client
// only gets the ticket prompt and the refusal is audited (aggregated, see limitNotice). The
// returned release frees the pending slot.
func (st *connState) beginApproval(conn ssh.ConnMetadata, u Username) (*core.LoginApproval, func()) {
	s := st.srv
	key := st.src.String()
	extra := map[string]any{"method": core.AuthBrowser}
	if s.apprLim.blocked(key) {
		s.limitNotice(st.ctx, key, st.ip, "too many browser logins from this source", extra)
		return nil, nil
	}
	if !s.pendingAppr.acquire(st.src) {
		s.limitNotice(st.ctx, key, st.ip, "too many pending browser logins", extra)
		return nil, nil
	}
	release := func() { s.pendingAppr.release(st.src) }
	if !s.apprRate.take() {
		release()
		s.limitNotice(st.ctx, "*", st.ip, "browser login rate exceeded", extra)
		return nil, nil
	}
	s.apprLim.fail(key)
	via := core.ViaDirect
	if u.Target == "" {
		via = core.ViaJump
	}
	appr, err := s.o.Approvals.Begin(st.ctx, core.LoginApprovalRequest{
		Purpose: core.ApprovalLogin, SourceIP: st.ip.String(), ClientVersion: st.clientVersion(conn),
		TargetName: u.Target, Login: u.Login, Via: via,
	})
	if err != nil {
		release()
		s.log.Error("begin login approval", "err", err)
		return nil, nil
	}
	return appr, release
}

func maxTime(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

func approvalText(title string, a *core.LoginApproval, now time.Time) string {
	mins := int(a.ExpiresAt.Sub(now).Round(time.Minute) / time.Minute)
	if mins < 1 {
		mins = 1
	}
	return fmt.Sprintf("%s\n  %s\nCode: %s · valid %d min\n", title, a.URL, a.Code, mins)
}

// ticketLogin redeems a ticket code typed at the keyboard-interactive prompt.
func (st *connState) ticketLogin(conn ssh.ConnMetadata, u Username, code string) (*ssh.Permissions, error) {
	s := st.srv
	if len(code) > 256 {
		st.fail(conn, core.AuthTicket, "invalid ticket", nil, nil)
		return nil, errAuth
	}
	hash := ids.HashSecret(code)
	ctx, cancel := context.WithTimeout(st.ctx, 10*time.Second)
	defer cancel()
	now := s.now()
	t, err := s.o.Store.FindTicketByHash(ctx, hash)
	if err != nil || t.UsesLeft <= 0 || !now.Before(t.ValidUntil) {
		st.fail(conn, core.AuthTicket, "invalid or expired ticket", nil, nil)
		return nil, errAuth
	}
	target, err := s.o.Store.GetTarget(ctx, t.TargetID)
	if err != nil {
		st.fail(conn, core.AuthTicket, "ticket target missing", nil, map[string]any{"ticket": t.ID})
		return nil, errAuth
	}
	mismatch := u.Login != "" && u.Login != t.Login
	if u.Target != "" && !strings.EqualFold(u.Target, target.Name) {
		if u.Explicit {
			mismatch = true
		} else if _, err := s.o.Store.GetTargetByName(ctx, u.Target); err == nil {
			mismatch = true // the user name names another target
		}
	}
	if mismatch {
		st.fail(conn, core.AuthTicket, "ticket not valid for this target or login", nil, map[string]any{"ticket": t.ID})
		return nil, errAuth
	}
	id := &core.Identity{
		UserName: "ticket:" + sanitize(t.Label, 64), Method: core.AuthTicket, TicketID: t.ID,
		SourceIP: st.ip, AuthTime: now.UTC(),
	}
	dec, err := s.deps.Authorize(ctx, id, t, target, t.Login, core.ActionConnect, "")
	if err != nil || !dec.Allowed {
		st.fail(conn, core.AuthTicket, "ticket denied: "+strings.Join(dec.Reasons, "; "), nil, map[string]any{"ticket": t.ID})
		return nil, errAuth
	}
	// Audit the use before consuming it (fail closed).
	if _, err := s.o.Audit.Emit(ctx, audit.Event{
		Type: audit.TTicketUsed, Severity: audit.SevNotice, Outcome: audit.OutcomeSuccess,
		Actor:   proxy.ActorFor(id),
		Subject: &audit.Subject{Kind: "ticket", ID: t.ID, Name: t.Label},
		Data:    map[string]any{"target": target.Name, "login": t.Login, "uses_left": t.UsesLeft - 1},
	}); err != nil {
		return nil, errAuth
	}
	redeemed, err := s.o.Store.RedeemTicket(ctx, hash, now)
	if err != nil {
		st.fail(conn, core.AuthTicket, "ticket used up", nil, map[string]any{"ticket": t.ID})
		return nil, errAuth
	}
	return st.firstFactor(conn, id, redeemed)
}

// ---------- after the first factor: step-up ----------

// firstFactor records the identity and decides whether a browser step-up is required.
func (st *connState) firstFactor(conn ssh.ConnMetadata, id *core.Identity, ticket *core.Ticket) (*ssh.Permissions, error) {
	s := st.srv
	st.mu.Lock()
	st.id, st.ticket, st.authUser = id, ticket, conn.User()
	st.mu.Unlock()
	if ticket == nil {
		if t, login := st.preResolve(conn); t != nil && login != "" {
			dec, err := s.deps.Authorize(st.ctx, id, nil, t, login, core.ActionConnect, "")
			if err == nil && dec.Allowed && dec.RequireConfirm {
				_, _ = s.o.Audit.Emit(st.ctx, audit.Event{
					Type: audit.TAuthAttempt, Severity: audit.SevInfo, Outcome: audit.OutcomePending, Actor: proxy.ActorFor(id),
					Subject: &audit.Subject{Kind: "target", ID: t.ID, Name: t.Name, Login: login},
					Data:    map[string]any{"method": id.Method, "step_up": "browser", "transport": "ssh"},
				})
				cs := &confirmState{st: st, target: t.Name, login: login, via: core.ViaDirect,
					setDeadline: func(d time.Time) { _ = st.raw.SetDeadline(d) }}
				return nil, &ssh.PartialSuccessError{Next: ssh.ServerAuthCallbacks{KeyboardInteractiveCallback: cs.confirm}}
			}
		}
	}
	if err := st.success(conn, id, nil); err != nil {
		return nil, err
	}
	return &ssh.Permissions{Extensions: map[string]string{"ferret-method": id.Method}}, nil
}

func (st *connState) success(conn ssh.ConnMetadata, id *core.Identity, extra map[string]any) error {
	data := map[string]any{"method": id.Method, "transport": "ssh", "username": sanitize(conn.User(), 320), "client": st.clientVersion(conn)}
	if id.KeyFP != "" {
		data["key_fp"] = id.KeyFP
	}
	if id.CertSerial != 0 {
		data["cert_serial"] = strconv.FormatUint(id.CertSerial, 10)
	}
	if id.TicketID != "" {
		data["ticket"] = id.TicketID
	}
	for k, v := range extra {
		data[k] = v
	}
	if _, err := st.srv.o.Audit.Emit(st.ctx, audit.Event{
		Type: audit.TAuthSuccess, Severity: audit.SevInfo, Outcome: audit.OutcomeSuccess, Actor: proxy.ActorFor(id), Data: data,
	}); err != nil {
		return errAuth // fail closed
	}
	return nil
}

// preResolve finds the target and login named in the user name (nil if none / unknown).
func (st *connState) preResolve(conn ssh.ConnMetadata) (*core.Target, string) {
	u, err := st.username(conn)
	if err != nil || u.Target == "" {
		return nil, ""
	}
	t, err := st.srv.o.Store.GetTargetByName(st.ctx, u.Target)
	if err != nil {
		return nil, ""
	}
	login, _ := st.srv.resolveLogin(st.ctx, st.id, nil, t, u.Login)
	return t, login
}

// confirmState runs a per-connection browser step-up (require_confirm).
type confirmState struct {
	st          *connState
	target      string
	login       string
	via         string
	setDeadline func(time.Time) // extends the handshake deadline of the connection being authenticated
	done        bool
}

func (cs *confirmState) confirm(conn ssh.ConnMetadata, client ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
	st, s := cs.st, cs.st.srv
	st.mu.Lock()
	id := st.id
	st.mu.Unlock()
	if id == nil || id.UserID == "" || s.o.Approvals == nil {
		return nil, errAuth
	}
	if s.userLim.blocked(id.UserID) || s.ipLim.blocked(st.src.String()) {
		return nil, errRateLimited
	}
	appr, err := s.o.Approvals.Begin(st.ctx, core.LoginApprovalRequest{
		Purpose: core.ApprovalConfirm, UserID: id.UserID, SourceIP: st.ip.String(), ClientVersion: st.clientVersion(conn),
		TargetName: cs.target, Login: cs.login, KeyFP: id.KeyFP, Via: cs.via,
	})
	if err != nil {
		s.log.Error("begin confirm approval", "err", err)
		return nil, errAuth
	}
	approved := false
	defer func() {
		if !approved {
			s.o.Approvals.Cancel(appr.ID)
		}
	}()
	if cs.setDeadline != nil {
		cs.setDeadline(appr.ExpiresAt.Add(30 * time.Second))
	}
	instruction := approvalText(fmt.Sprintf("%s@%s requires a confirmation in your browser:", cs.login, cs.target), appr, s.now())
	if _, err := client("Ferret confirmation", instruction, []string{"Press Enter once confirmed: "}, []bool{false}); err != nil {
		return nil, err
	}
	wctx, cancel := context.WithDeadline(st.ctx, appr.ExpiresAt)
	approver, err := s.o.Approvals.Wait(wctx, appr.ID)
	cancel()
	user := &core.User{ID: id.UserID, Name: id.UserName}
	if err != nil || approver == nil || approver.UserID != id.UserID {
		st.failProven(conn, "confirm", "step-up confirmation denied or expired", user, map[string]any{"approval": appr.ID})
		return nil, &ssh.BannerError{Err: errAuth, Message: "Ferret: confirmation denied or expired.\r\n"}
	}
	approved = true
	st.mu.Lock()
	if cs.via == core.ViaDirect {
		st.confirmed = true
	}
	cs.done = true
	st.mu.Unlock()
	if err := st.success(conn, id, map[string]any{"step_up": "browser", "approval": appr.ID}); err != nil {
		return nil, err
	}
	return &ssh.Permissions{Extensions: map[string]string{"ferret-method": id.Method}}, nil
}

// resolveLogin returns the requested login or the policy's default login for the target.
func (s *Server) resolveLogin(ctx context.Context, id *core.Identity, ticket *core.Ticket, t *core.Target, requested string) (string, error) {
	if requested != "" {
		if !policy.ValidLogin(requested) {
			return "", errors.New("invalid login")
		}
		return requested, nil
	}
	if ticket != nil {
		return ticket.Login, nil
	}
	if id == nil {
		return "", errors.New("no identity")
	}
	logins, err := s.o.Authz.Logins(ctx, id, t)
	if err != nil {
		return "", err
	}
	for _, l := range logins {
		if l != "*" && policy.ValidLogin(l) {
			return l, nil
		}
	}
	return "", errors.New("no default login")
}
