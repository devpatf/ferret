package auth

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/devpatf/ferret/internal/audit"
	"github.com/devpatf/ferret/internal/config"
	"github.com/devpatf/ferret/internal/core"
	"github.com/devpatf/ferret/internal/ids"
	"github.com/devpatf/ferret/internal/notify"
)

// Approval errors returned by Wait.
var (
	ErrApprovalDenied   = errors.New("login was denied in the browser")
	ErrApprovalExpired  = errors.New("login approval expired")
	ErrApprovalCanceled = errors.New("login approval canceled")
	// ErrBrowserLoginDisabled is returned by Begin when security.browser_login is off.
	ErrBrowserLoginDisabled = errors.New("browser login is disabled")
)

// Approval states.
const (
	ApprovalPending  = "pending"
	ApprovalApproved = "approved"
	ApprovalDenied   = "denied"
	ApprovalExpired  = "expired"
	ApprovalCanceled = "canceled"
)

// Approvals implements the SSH browser confirmation (contracts §4.5). Pending approvals are kept in
// memory: they live for config.BrowserApprovalTTL and an SSH client waits on them.
type Approvals struct {
	s     *Service
	now   func() time.Time
	limit *Limiter

	mu     sync.Mutex
	byID   map[string]*pendingApproval
	byCode map[string]string
}

type pendingApproval struct {
	la       core.LoginApproval
	req      core.LoginApprovalRequest
	state    string
	result   *core.Identity
	done     chan struct{}
	timer    *time.Timer
	userName string // bound user's name (confirm)
}

// NewApprovals creates the approval broker.
func NewApprovals(s *Service) *Approvals {
	return &Approvals{s: s, now: time.Now, limit: NewLimiter(10, 5, nil), byID: map[string]*pendingApproval{}, byCode: map[string]string{}}
}

// NormalizeCode upper-cases a code and restores the dash ("k7qm2xrd" → "K7QM-2XRD").
func NormalizeCode(c string) string {
	c = strings.ToUpper(strings.NewReplacer("-", "", " ", "").Replace(strings.TrimSpace(c)))
	if len(c) == 8 {
		return c[:4] + "-" + c[4:]
	}
	return c
}

// Begin creates a pending approval.
func (a *Approvals) Begin(ctx context.Context, req core.LoginApprovalRequest) (*core.LoginApproval, error) {
	if req.Purpose != core.ApprovalLogin && req.Purpose != core.ApprovalConfirm {
		return nil, fmt.Errorf("approvals: unknown purpose %q", req.Purpose)
	}
	if req.Purpose == core.ApprovalLogin && !a.s.BoolSetting(ctx, "security.browser_login", true) {
		return nil, ErrBrowserLoginDisabled
	}
	p := &pendingApproval{req: req, state: ApprovalPending, done: make(chan struct{})}
	if req.Purpose == core.ApprovalConfirm {
		if req.UserID == "" {
			return nil, errors.New("approvals: confirm requires UserID")
		}
		u, err := a.s.st.GetUser(ctx, req.UserID)
		if err != nil || !u.Active() {
			return nil, errors.New("approvals: user not active")
		}
		p.userName = u.Name
	}
	if !a.limit.Allow("ip:" + req.SourceIP) {
		return nil, ErrRateLimited
	}
	a.mu.Lock()
	if len(a.byID) > 10000 {
		a.mu.Unlock()
		return nil, ErrRateLimited
	}
	code := ids.Code(2)
	for a.byCode[code] != "" {
		code = ids.Code(2)
	}
	ttl := config.BrowserApprovalTTL
	p.la = core.LoginApproval{ID: ids.New(ids.Approval), Code: code, URL: strings.TrimRight(a.s.cfg.PublicURL, "/") + "/a/" + code, ExpiresAt: a.now().Add(ttl).UTC()}
	a.mu.Unlock()

	if _, err := a.s.emit(ctx, audit.Event{Type: audit.TLoginApproval, Actor: a.sshActor(p), Subject: a.subject(p), Outcome: audit.OutcomePending,
		Data: a.data(p, "created", nil)}); err != nil {
		return nil, err
	}
	a.mu.Lock()
	a.byID[p.la.ID] = p
	a.byCode[code] = p.la.ID
	p.timer = time.AfterFunc(ttl, func() { a.expire(p.la.ID) })
	a.mu.Unlock()
	la := p.la
	return &la, nil
}

func (a *Approvals) sshActor(p *pendingApproval) audit.Actor {
	act := audit.Actor{Kind: audit.ActorAnonymous, IP: p.req.SourceIP, Auth: core.AuthBrowser}
	if p.req.UserID != "" {
		act.Kind, act.ID, act.Name = audit.ActorUser, p.req.UserID, p.userName
	}
	return act
}

func (a *Approvals) subject(p *pendingApproval) *audit.Subject {
	return &audit.Subject{Kind: "target", Name: p.req.TargetName, Login: p.req.Login}
}

func (a *Approvals) data(p *pendingApproval, action string, extra map[string]any) map[string]any {
	d := map[string]any{"action": action, "approval_id": p.la.ID, "purpose": p.req.Purpose, "source_ip": p.req.SourceIP,
		"client_version": p.req.ClientVersion, "via": p.req.Via}
	if p.req.KeyFP != "" {
		d["key_fp"] = p.req.KeyFP
	}
	for k, v := range extra {
		d[k] = v
	}
	return d
}

func (a *Approvals) expire(id string) {
	a.mu.Lock()
	p, ok := a.byID[id]
	if !ok || p.state != ApprovalPending {
		a.mu.Unlock()
		return
	}
	p.state = ApprovalExpired
	close(p.done)
	a.mu.Unlock()
	_, _ = a.s.emit(context.Background(), audit.Event{Type: audit.TLoginApproval, Actor: a.sshActor(p), Subject: a.subject(p), Outcome: audit.OutcomeFailure,
		Data: a.data(p, "expired", nil)})
	// keep the entry for a minute so the browser can show "expired", then forget it
	time.AfterFunc(time.Minute, func() { a.forget(id) })
}

func (a *Approvals) forget(id string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if p, ok := a.byID[id]; ok {
		delete(a.byCode, p.la.Code)
		delete(a.byID, id)
		if p.timer != nil {
			p.timer.Stop()
		}
	}
}

// Wait blocks until the approval is decided, expires, is canceled or ctx ends.
func (a *Approvals) Wait(ctx context.Context, id string) (*core.Identity, error) {
	a.mu.Lock()
	p, ok := a.byID[id]
	a.mu.Unlock()
	if !ok {
		return nil, ErrApprovalExpired
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-p.done:
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	switch p.state {
	case ApprovalApproved:
		id := *p.result
		return &id, nil
	case ApprovalDenied:
		return nil, ErrApprovalDenied
	case ApprovalCanceled:
		return nil, ErrApprovalCanceled
	}
	return nil, ErrApprovalExpired
}

// Cancel aborts a pending approval (SSH client disconnected).
func (a *Approvals) Cancel(id string) {
	a.mu.Lock()
	p, ok := a.byID[id]
	if ok && p.state == ApprovalPending {
		p.state = ApprovalCanceled
		close(p.done)
	}
	a.mu.Unlock()
	if ok {
		a.forget(id)
	}
}

// ApprovalView is what the browser sees (GET /api/v1/approvals/{code}).
type ApprovalView struct {
	ID            string    `json:"id"`
	Purpose       string    `json:"purpose"`
	Code          string    `json:"code"`
	Status        string    `json:"status"`
	SourceIP      string    `json:"source_ip"`
	ClientVersion string    `json:"client_version"`
	Target        string    `json:"target"`
	Login         string    `json:"login"`
	KeyFP         string    `json:"key_fp,omitempty"`
	Via           string    `json:"via"`
	ExpiresAt     time.Time `json:"expires_at"`
	User          *struct {
		Name string `json:"name"`
	} `json:"user,omitempty"`
	SameIP bool `json:"same_ip"` // browser IP equals SSH source IP
}

// find returns the approval for code if sess may see it. Approvals bound to another user are
// reported as not found (no enumeration).
func (a *Approvals) find(code string, sess *Session) (*pendingApproval, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	id, ok := a.byCode[NormalizeCode(code)]
	if !ok {
		return nil, ErrNotFound
	}
	p := a.byID[id]
	if p.req.Purpose == core.ApprovalConfirm && p.req.UserID != sess.User.ID {
		return nil, ErrNotFound
	}
	return p, nil
}

// Lookup returns the approval details for the logged-in user.
func (a *Approvals) Lookup(ctx context.Context, code string, sess *Session, browserIP netip.Addr) (*ApprovalView, error) {
	if !a.limit.Allow("lookup:" + sess.User.ID) {
		return nil, ErrRateLimited
	}
	p, err := a.find(code, sess)
	if err != nil {
		return nil, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	v := &ApprovalView{ID: p.la.ID, Purpose: p.req.Purpose, Code: p.la.Code, Status: p.state, SourceIP: p.req.SourceIP, ClientVersion: p.req.ClientVersion,
		Target: p.req.TargetName, Login: p.req.Login, KeyFP: p.req.KeyFP, Via: p.req.Via, ExpiresAt: p.la.ExpiresAt, SameIP: sameIP(browserIP, p.req.SourceIP)}
	if p.userName != "" {
		v.User = &struct {
			Name string `json:"name"`
		}{p.userName}
	}
	return v, nil
}

func sameIP(browser netip.Addr, ssh string) bool {
	s, err := netip.ParseAddr(ssh)
	return err == nil && browser.IsValid() && s.Unmap() == browser.Unmap()
}

// LoginApprovalFresh bounds how old the authentication behind a browser login approval may be.
var LoginApprovalFresh = 5 * time.Minute

// ErrSourceIPAck is returned when the browser's address differs from the SSH client's and the
// request did not acknowledge the SSH source address.
var ErrSourceIPAck = fmt.Errorf("%w: your browser's address differs from the SSH client's address; confirm the SSH source address (acknowledge_source_ip) to approve", ErrBadRequest)

// freshSSO: an SSO session whose IdP-asserted auth_time is at most d old.
func (a *Approvals) freshSSO(sess *Session, d time.Duration) bool {
	return sess.Identity.Method == core.AuthOIDC && sess.Record.HasFlag(FlagIdPAuthTime) && a.s.FreshAuth(sess, d)
}

// freshStrong: an authentication at most d old that was either an SSO login with an IdP-asserted
// auth_time or a local authentication with a second factor (password+TOTP, passkey).
func (a *Approvals) freshStrong(sess *Session, d time.Duration) bool {
	if sess.Identity.Method == core.AuthOIDC {
		return a.freshSSO(sess, d)
	}
	return a.s.FreshAuth(sess, d) && hasSecondFactor(sess.Identity.AMR)
}

func hasSecondFactor(amr []string) bool {
	for _, m := range amr {
		switch m {
		case "otp", "hwk", "mfa":
			return true
		}
	}
	return false
}

// Approve confirms a pending approval as the session user. ackIP is the SSH source address the user
// confirmed on the page; it is required when the browser's address differs from it.
func (a *Approvals) Approve(ctx context.Context, code string, sess *Session, browserIP netip.Addr, assertion *Assertion, ackIP string) error {
	if sess.Enrollment() {
		return ErrForbidden
	}
	p, err := a.find(code, sess)
	if err != nil {
		return err
	}
	a.mu.Lock()
	state := p.state
	a.mu.Unlock()
	if state != ApprovalPending || a.now().After(p.la.ExpiresAt) {
		return fmt.Errorf("%w: approval is %s", ErrConflict, state)
	}
	if a.s.BoolSetting(ctx, "security.require_same_ip", false) && !sameIP(browserIP, p.req.SourceIP) {
		_, _ = a.s.emit(ctx, audit.Event{Type: audit.TLoginApproval, Severity: audit.SevWarning, Actor: ActorFor(sess.Identity), Subject: a.subject(p),
			Outcome: audit.OutcomeDenied, Data: a.data(p, "rejected", map[string]any{"reason": "ip_mismatch", "browser_ip": browserIP.String()})})
		return fmt.Errorf("%w: your browser's address differs from the SSH client's address", ErrForbidden)
	}
	same := sameIP(browserIP, p.req.SourceIP)
	if p.req.Purpose == core.ApprovalLogin && !same {
		// consent phishing: whoever approves from elsewhere has to confirm the SSH source address
		// explicitly (checked before a passkey assertion is consumed)
		ack, err := netip.ParseAddr(strings.TrimSpace(ackIP))
		src, err2 := netip.ParseAddr(p.req.SourceIP)
		if err != nil || err2 != nil || ack.Unmap() != src.Unmap() {
			return ErrSourceIPAck
		}
	}
	acr, amr := sess.Identity.ACR, sess.Identity.AMR
	fresh := false
	if assertion != nil {
		if err := a.s.VerifySessionAssertion(ctx, sess.User, assertion); err != nil {
			return ErrInvalidCredentials
		}
		fresh, acr, amr = true, "mfa", []string{"hwk"}
	} else if p.req.Purpose == core.ApprovalConfirm {
		fresh = a.freshSSO(sess, SSOFreshForConfirm)
	} else {
		fresh = a.freshStrong(sess, LoginApprovalFresh)
	}
	if !fresh {
		return fmt.Errorf("%w: approving needs a passkey confirmation or a fresh login (SSO, or password and second factor)", ErrReauthRequired)
	}
	id, err := a.s.st.IdentityFor(ctx, sess.User, core.AuthBrowser)
	if err != nil {
		return err
	}
	id.ACR, id.AMR, id.KeyFP = acr, amr, p.req.KeyFP
	if ip, err := netip.ParseAddr(p.req.SourceIP); err == nil {
		id.SourceIP = ip
	}
	if _, err := a.s.emit(ctx, audit.Event{Type: audit.TLoginApproval, Actor: ActorFor(sess.Identity), Subject: a.subject(p), Outcome: audit.OutcomeSuccess,
		Data: a.data(p, "approved", map[string]any{"browser_ip": browserIP.String(), "fresh": fresh, "same_ip": same})}); err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if p.state != ApprovalPending {
		return fmt.Errorf("%w: approval is %s", ErrConflict, p.state)
	}
	p.state, p.result = ApprovalApproved, id
	close(p.done)
	return nil
}

// Deny rejects a pending approval ("this wasn't me") and alerts admins and auditors.
func (a *Approvals) Deny(ctx context.Context, code string, sess *Session, browserIP netip.Addr) error {
	p, err := a.find(code, sess)
	if err != nil {
		return err
	}
	if _, err := a.s.emit(ctx, audit.Event{Type: audit.TLoginApproval, Severity: audit.SevHigh, Actor: ActorFor(sess.Identity), Subject: a.subject(p),
		Outcome: audit.OutcomeDenied, Data: a.data(p, "denied", map[string]any{"browser_ip": browserIP.String(), "reason": "user_denied"})}); err != nil {
		return err
	}
	a.mu.Lock()
	if p.state == ApprovalPending {
		p.state = ApprovalDenied
		close(p.done)
	}
	a.mu.Unlock()
	a.s.notifyMsg(ctx, notify.Message{Event: audit.TLoginApproval, Severity: audit.SevHigh, To: []string{notify.ToAdmins, notify.ToAuditors},
		Title: "SSH login denied by user", Users: []string{sess.User.Name},
		Body: fmt.Sprintf("%s reported an SSH login they did not start: %s@%s from %s (%s).", sess.User.Name, p.req.Login, p.req.TargetName, p.req.SourceIP, p.req.ClientVersion)})
	return nil
}
