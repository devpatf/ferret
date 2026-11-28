// Package auth implements web authentication for Ferret: local accounts (argon2id + TOTP/passkey),
// WebAuthn/passkeys incl. usernameless login, OIDC with group/role mapping, web sessions, re-auth,
// rate limiting and lockout, the first-run setup and the SSH browser confirmation (Approvals).
package auth

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/devpatf/ferret/internal/audit"
	"github.com/devpatf/ferret/internal/config"
	"github.com/devpatf/ferret/internal/core"
	"github.com/devpatf/ferret/internal/ids"
	"github.com/devpatf/ferret/internal/notify"
	"github.com/devpatf/ferret/internal/secrets"
	"github.com/devpatf/ferret/internal/store"
)

// CookieName is the session cookie (contracts §5).
const CookieName = "ferret_session"

// Session flags.
const (
	FlagEnroll = "enroll" // MFA enrollment only
	// FlagIdPAuthTime marks SSO sessions whose auth_time was asserted by the identity provider (only
	// those count as a fresh SSO authentication).
	FlagIdPAuthTime = "idp_auth_time"
)

// Timing parameters (variables for tests).
var (
	IdleTimeout        = 2 * time.Hour
	MFATokenTTL        = 5 * time.Minute
	FlowTTL            = 5 * time.Minute
	SSOFreshForConfirm = 2 * time.Minute
	RefreshInterval    = 15 * time.Minute
	MaxBreakGlass      = 2
)

// Errors returned to the API layer (mapped to error codes there).
var (
	ErrInvalidCredentials = errors.New("invalid credentials")
	ErrLocked             = errors.New("too many failed attempts, try again later")
	ErrRateLimited        = errors.New("too many requests")
	ErrSessionInvalid     = errors.New("session invalid or expired")
	ErrReauthRequired     = errors.New("re-authentication required")
	ErrUseSSO             = errors.New("this account signs in via SSO; re-authenticate with the identity provider")
	ErrForbidden          = errors.New("forbidden")
	ErrNotFound           = errors.New("not found")
	ErrConflict           = errors.New("conflict")
	ErrBadRequest         = errors.New("bad request")
)

// Notifier is implemented by *notify.Notifier.
type Notifier interface {
	Notify(ctx context.Context, m notify.Message)
}

// Options configures the Service.
type Options struct {
	Config     *config.Config
	Store      *store.Store
	Box        *secrets.Box
	Audit      audit.Emitter
	Notifier   Notifier     // may be nil
	Logger     *slog.Logger // may be nil
	Now        func() time.Time
	HTTPClient *http.Client // used for OIDC (discovery, token, JWKS); nil = default
}

// Service is the web authentication service.
type Service struct {
	cfg    *config.Config
	st     *store.Store
	box    *secrets.Box
	audit  audit.Emitter
	notify Notifier
	log    *slog.Logger
	now    func() time.Time

	wa *webauthn.WebAuthn

	ipLimiter *Limiter
	// Web login brute-force protection (L2): failures lock an account only for the address they come
	// from; across all addresses an account is only slowed down; break-glass accounts are never
	// locked, only rate-limited per address; passkey logins are not affected.
	userIPLockout *Lockout  // key "user:<name>|ip:<addr>"
	ipLockout     *Lockout  // key "ip:<addr>" (any account)
	userThrottle  *Throttle // key "user:<name>": global per-account ceiling (delay only)
	bgLimiter     *Limiter  // key "user:<name>|ip:<addr>" for break-glass accounts
	sleep         func(ctx context.Context, d time.Duration) error

	mu      sync.Mutex
	mfa     map[string]*mfaPending // mfa_token → pending second factor
	flows   map[string]*waFlow     // webauthn flow_id → ceremony state
	enrolls map[string]*totpEnroll // TOTP enroll_id → secret
	setup   *setupState            // first-run setup (nil when not needed)
	setupMu sync.Mutex

	OIDC *OIDC
}

type mfaPending struct {
	userID   string
	expires  time.Time
	attempts int
	flowID   string
}

type totpEnroll struct {
	userID  string
	secret  string
	expires time.Time
}

// New creates the auth service.
func New(o Options) (*Service, error) {
	if o.Config == nil || o.Store == nil || o.Box == nil || o.Audit == nil {
		return nil, errors.New("auth: Config, Store, Box and Audit are required")
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	s := &Service{
		cfg: o.Config, st: o.Store, box: o.Box, audit: o.Audit, notify: o.Notifier, log: o.Logger, now: o.Now,
		ipLimiter:     NewLimiter(20, 10, o.Now),
		userIPLockout: NewLockout(5, time.Minute, time.Hour, o.Now),
		ipLockout:     NewLockout(30, time.Minute, time.Hour, o.Now),
		userThrottle:  NewThrottle(10, 250*time.Millisecond, 3*time.Second, 15*time.Minute, o.Now),
		bgLimiter:     NewLimiter(3, 5, o.Now),
		sleep:         sleepCtx,
		mfa:           map[string]*mfaPending{},
		flows:         map[string]*waFlow{},
		enrolls:       map[string]*totpEnroll{},
	}
	wa, err := newWebAuthn(o.Config)
	if err != nil {
		return nil, err
	}
	s.wa = wa
	if wa == nil {
		s.log.Warn("passkeys disabled: public_url has no domain name (WebAuthn needs one)")
	}
	s.OIDC = newOIDC(s, o.HTTPClient)
	return s, nil
}

// Now returns the service clock.
func (s *Service) Now() time.Time { return s.now() }

// ---------- sessions ----------

// Session is an authenticated web session.
type Session struct {
	Record   *store.WebSession
	User     *core.User
	Identity *core.Identity
}

// Enrollment reports whether the session is restricted to MFA enrollment.
func (s *Session) Enrollment() bool { return s.Record.HasFlag(FlagEnroll) }

// NewSessionParams describes a successful login.
type NewSessionParams struct {
	User      *core.User
	Method    string
	ACR       string
	AMR       []string
	Provider  string
	OIDCSID   string
	Refresh   string // OIDC refresh token (encrypted before storing)
	IP        netip.Addr
	UserAgent string
	Flags     []string
	AuthTime  time.Time // default now
}

// CreateSession stores a new session and returns it with the raw cookie value. Callers must delete
// any pre-existing session of the browser (no session fixation: ids are never reused).
func (s *Service) CreateSession(ctx context.Context, p NewSessionParams) (*Session, string, error) {
	now := s.now().UTC()
	cookie := ids.HexToken(32)
	hash := ids.HashSecret(cookie)
	authTime := p.AuthTime
	if authTime.IsZero() {
		authTime = now
	}
	id, err := s.st.IdentityFor(ctx, p.User, p.Method)
	if err != nil {
		return nil, "", err
	}
	id.ACR, id.AMR, id.AuthTime, id.SourceIP = p.ACR, p.AMR, authTime, p.IP
	idJSON, _ := json.Marshal(id)
	ws := &store.WebSession{
		IDHash: hash, UserID: p.User.ID, Identity: string(idJSON), CSRF: ids.HexToken(32),
		Provider: p.Provider, OIDCSID: p.OIDCSID, CreatedAt: now, LastSeenAt: now, AuthTime: authTime,
		ExpiresAt: now.Add(config.WebSessionTTL), IP: p.IP.String(), UserAgent: truncate(p.UserAgent, 256), Flags: p.Flags,
	}
	if p.Refresh != "" {
		enc, err := s.box.Seal(refreshPurpose(hash), []byte(p.Refresh))
		if err != nil {
			return nil, "", err
		}
		ws.RefreshEnc = enc
		ws.RefreshedAt = &now
	}
	if err := s.st.CreateWebSession(ctx, ws); err != nil {
		return nil, "", err
	}
	return &Session{Record: ws, User: p.User, Identity: id}, cookie, nil
}

// sessionSourceOK: a session of an SSO account must come from that account's identity provider
// (it is then revalidated and subject to back-channel logout). Sessions created any other way, e.g.
// by a passkey login before that was restricted to local accounts, are invalid.
func sessionSourceOK(u *core.User, ws *store.WebSession) bool {
	if u.Source == core.SourceLocal {
		return true
	}
	return ws.Provider != "" && u.Source == core.SourceOIDCPrefix+ws.Provider
}

func refreshPurpose(hash string) string { return "websession-refresh:" + hash }

// Authenticate resolves a session cookie. Expired or idle sessions are deleted.
func (s *Service) Authenticate(ctx context.Context, cookie string, ip netip.Addr) (*Session, error) {
	if len(cookie) != 64 {
		return nil, ErrSessionInvalid
	}
	hash := ids.HashSecret(cookie)
	ws, err := s.st.GetWebSession(ctx, hash)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, ErrSessionInvalid
		}
		return nil, err
	}
	now := s.now()
	if !now.Before(ws.ExpiresAt) || now.Sub(ws.LastSeenAt) > IdleTimeout {
		_ = s.st.DeleteWebSession(ctx, hash)
		return nil, ErrSessionInvalid
	}
	u, err := s.st.GetUser(ctx, ws.UserID)
	if err != nil || !u.Active() || !sessionSourceOK(u, ws) {
		_ = s.st.DeleteWebSession(ctx, hash)
		return nil, ErrSessionInvalid
	}
	var stored core.Identity
	_ = json.Unmarshal([]byte(ws.Identity), &stored)
	id, err := s.st.IdentityFor(ctx, u, stored.Method)
	if err != nil {
		return nil, err
	}
	id.ACR, id.AMR, id.AuthTime, id.SourceIP = stored.ACR, stored.AMR, ws.AuthTime, ip
	if now.Sub(ws.LastSeenAt) > time.Minute {
		_ = s.st.TouchWebSession(ctx, hash, now)
		ws.LastSeenAt = now
	}
	return &Session{Record: ws, User: u, Identity: id}, nil
}

// Logout deletes the session.
func (s *Service) Logout(ctx context.Context, sess *Session) error {
	if _, err := s.emit(ctx, audit.Event{Type: audit.TAuthLogout, Actor: ActorFor(sess.Identity), Outcome: audit.OutcomeSuccess,
		Data: map[string]any{"method": sess.Identity.Method}}); err != nil {
		return err
	}
	return s.st.DeleteWebSession(ctx, sess.Record.IDHash)
}

// CheckCSRF compares the request token with the session token in constant time.
func CheckCSRF(sess *Session, token string) bool {
	return token != "" && subtle.ConstantTimeCompare([]byte(token), []byte(sess.Record.CSRF)) == 1
}

// FreshAuth reports whether the session authenticated within d.
func (s *Service) FreshAuth(sess *Session, d time.Duration) bool {
	return s.now().Sub(sess.Record.AuthTime) <= d
}

// PruneSessions removes expired and idle sessions (background job).
func (s *Service) PruneSessions(ctx context.Context) (int, error) {
	now := s.now()
	return s.st.PruneWebSessions(ctx, now, now.Add(-IdleTimeout))
}

// Cookie builds the session cookie.
func (s *Service) Cookie(value string, maxAge time.Duration) *http.Cookie {
	c := &http.Cookie{Name: CookieName, Value: value, Path: "/", HttpOnly: true, Secure: !s.cfg.Dev, SameSite: http.SameSiteStrictMode}
	if maxAge > 0 {
		c.MaxAge = int(maxAge.Seconds())
	} else if maxAge < 0 || value == "" {
		c.MaxAge = -1
	}
	return c
}

// ---------- local login ----------

// MFAChallenge is returned when a second factor is needed.
type MFAChallenge struct {
	Token    string       `json:"mfa_token"`
	Methods  []string     `json:"methods"`
	WebAuthn *FlowOptions `json:"webauthn,omitempty"`
	Required bool         `json:"mfa_required"`
}

// LoginResult is either a session or an MFA challenge.
type LoginResult struct {
	Session *Session
	Cookie  string
	MFA     *MFAChallenge
}

func lockKey(name string) string { return "user:" + strings.ToLower(strings.TrimSpace(name)) }

func userIPKey(name string, ip netip.Addr) string { return lockKey(name) + "|ip:" + ip.String() }

// gate applies the brute-force protection before a password or second-factor check of account name
// from ip. It returns ErrLocked when the attempt must be refused.
func (s *Service) gate(ctx context.Context, name string, breakGlass bool, ip netip.Addr) error {
	if locked, _ := s.ipLockout.Locked("ip:" + ip.String()); locked {
		return ErrLocked
	}
	if breakGlass {
		if !s.bgLimiter.Allow(userIPKey(name, ip)) {
			return ErrLocked
		}
	} else if locked, _ := s.userIPLockout.Locked(userIPKey(name, ip)); locked {
		return ErrLocked
	}
	if d := s.userThrottle.Delay(lockKey(name)); d > 0 {
		if err := s.sleep(ctx, d); err != nil {
			return err
		}
	}
	return nil
}

// failed records a failed attempt (see gate).
func (s *Service) failed(name string, breakGlass bool, ip netip.Addr) {
	if !breakGlass {
		s.userIPLockout.Fail(userIPKey(name, ip))
	}
	s.userThrottle.Fail(lockKey(name))
}

// succeeded clears the per-address lockout after a successful authentication.
func (s *Service) succeeded(name string, ip netip.Addr) { s.userIPLockout.Reset(userIPKey(name, ip)) }

// AllowIP applies the per-IP rate limit for unauthenticated endpoints.
func (s *Service) AllowIP(ip netip.Addr) bool { return s.ipLimiter.Allow("ip:" + ip.String()) }

// Login verifies a local username/password.
func (s *Service) Login(ctx context.Context, username, password string, ip netip.Addr, ua string) (*LoginResult, error) {
	if !s.AllowIP(ip) {
		return nil, ErrRateLimited
	}
	username = strings.TrimSpace(username)
	actor := audit.Actor{Kind: audit.ActorAnonymous, Name: truncate(username, 64), IP: ip.String(), Auth: core.AuthPassword}
	u, err := s.st.GetUserByName(ctx, username)
	hash := ""
	if err == nil {
		hash = u.PasswordHash
	} else if !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	breakGlass := u != nil && u.BreakGlass
	if err := s.gate(ctx, username, breakGlass, ip); err != nil {
		if errors.Is(err, ErrLocked) {
			_, _ = s.emit(ctx, audit.Event{Type: audit.TAuthFailure, Severity: audit.SevWarning, Actor: actor, Outcome: audit.OutcomeDenied, Data: map[string]any{"reason": "locked", "channel": "web"}})
		}
		return nil, err
	}
	ok := VerifyPassword(hash, password) && u != nil
	reason := "bad_credentials"
	if ok && !u.Active() {
		ok, reason = false, "disabled"
	}
	if ok && u.Source != core.SourceLocal {
		ok, reason = false, "not_local"
	}
	ssoOnly := s.BoolSetting(ctx, "security.sso_only", false)
	if ok && ssoOnly && !u.BreakGlass {
		ok, reason = false, "sso_only"
	}
	if !ok {
		s.failed(username, breakGlass, ip)
		s.ipLockout.Fail("ip:" + ip.String())
		if u != nil {
			actor.Kind, actor.ID = audit.ActorUser, u.ID
		}
		_, _ = s.emit(ctx, audit.Event{Type: audit.TAuthFailure, Severity: audit.SevNotice, Actor: actor, Outcome: audit.OutcomeFailure, Data: map[string]any{"reason": reason, "channel": "web"}})
		return nil, ErrInvalidCredentials
	}
	factors, err := s.st.ListMFAFactors(ctx, u.ID)
	if err != nil {
		return nil, err
	}
	if len(factors) > 0 {
		ch, err := s.newMFAChallenge(ctx, u, factors)
		if err != nil {
			return nil, err
		}
		return &LoginResult{MFA: ch}, nil
	}
	var flags []string
	if s.isStaff(ctx, u) {
		flags = []string{FlagEnroll} // MFA is mandatory for local admins and auditors
	}
	sess, cookie, err := s.finishLocal(ctx, u, core.AuthPassword, "", []string{"pwd"}, ip, ua, flags, ssoOnly)
	if err != nil {
		return nil, err
	}
	return &LoginResult{Session: sess, Cookie: cookie}, nil
}

// isStaff reports whether u holds admin or auditor (for both MFA is mandatory).
func (s *Service) isStaff(ctx context.Context, u *core.User) bool {
	roles, err := s.st.UserRoles(ctx, u.ID)
	if err != nil {
		return true // fail safe: demand MFA
	}
	for _, r := range roles {
		if r == core.RoleAdmin || r == core.RoleAuditor {
			return true
		}
	}
	return false
}

func (s *Service) newMFAChallenge(ctx context.Context, u *core.User, factors []*store.MFAFactor) (*MFAChallenge, error) {
	ch := &MFAChallenge{Token: ids.HexToken(32), Required: true}
	hasTOTP, hasWA := false, false
	for _, f := range factors {
		switch f.Kind {
		case store.MFATOTP:
			hasTOTP = true
		case store.MFAWebAuthn:
			hasWA = true
		}
	}
	p := &mfaPending{userID: u.ID, expires: s.now().Add(MFATokenTTL)}
	if hasTOTP {
		ch.Methods = append(ch.Methods, "totp")
	}
	if hasWA {
		ch.Methods = append(ch.Methods, "webauthn")
		opts, err := s.beginUserAssertion(ctx, u, flowMFA)
		if err != nil {
			return nil, err
		}
		ch.WebAuthn = opts
		p.flowID = opts.FlowID
	}
	s.mu.Lock()
	s.gcLocked()
	s.mfa[ids.HashSecret(ch.Token)] = p
	s.mu.Unlock()
	return ch, nil
}

// CompleteMFA verifies the second factor of a pending login.
func (s *Service) CompleteMFA(ctx context.Context, token, totpCode string, assertion *Assertion, ip netip.Addr, ua string) (*LoginResult, error) {
	if !s.AllowIP(ip) {
		return nil, ErrRateLimited
	}
	key := ids.HashSecret(token)
	s.mu.Lock()
	p, ok := s.mfa[key]
	if ok {
		p.attempts++
		if p.attempts > 5 || s.now().After(p.expires) {
			delete(s.mfa, key)
			ok = false
		}
	}
	s.mu.Unlock()
	if !ok {
		return nil, ErrInvalidCredentials
	}
	u, err := s.st.GetUser(ctx, p.userID)
	if err != nil || !u.Active() {
		return nil, ErrInvalidCredentials
	}
	if err := s.gate(ctx, u.Name, u.BreakGlass, ip); err != nil {
		return nil, err
	}
	var amr []string
	switch {
	case totpCode != "":
		if s.verifyTOTP(ctx, u.ID, totpCode) {
			amr = []string{"pwd", "otp"}
		}
	case assertion != nil && assertion.FlowID == p.flowID:
		if _, err := s.finishUserAssertion(ctx, u, flowMFA, assertion); err == nil {
			amr = []string{"pwd", "hwk"}
		}
	}
	if amr == nil {
		s.failed(u.Name, u.BreakGlass, ip)
		_, _ = s.emit(ctx, audit.Event{Type: audit.TAuthFailure, Severity: audit.SevNotice, Actor: audit.Actor{Kind: audit.ActorUser, ID: u.ID, Name: u.Name, IP: ip.String(), Auth: core.AuthPassword},
			Outcome: audit.OutcomeFailure, Data: map[string]any{"reason": "bad_second_factor", "channel": "web"}})
		return nil, ErrInvalidCredentials
	}
	s.mu.Lock()
	delete(s.mfa, key)
	s.mu.Unlock()
	sess, cookie, err := s.finishLocal(ctx, u, core.AuthPassword, "mfa", amr, ip, ua, nil, s.BoolSetting(ctx, "security.sso_only", false))
	if err != nil {
		return nil, err
	}
	return &LoginResult{Session: sess, Cookie: cookie}, nil
}

// finishLocal emits the success (and break-glass) events, then creates the session.
func (s *Service) finishLocal(ctx context.Context, u *core.User, method, acr string, amr []string, ip netip.Addr, ua string, flags []string, ssoOnly bool) (*Session, string, error) {
	actor := audit.Actor{Kind: audit.ActorUser, ID: u.ID, Name: u.Name, IP: ip.String(), Auth: method, ACR: acr}
	if ssoOnly && u.BreakGlass {
		if _, err := s.emit(ctx, audit.Event{Type: audit.TAuthBreakGlass, Severity: audit.SevHigh, Actor: actor, Outcome: audit.OutcomeSuccess,
			Data: map[string]any{"channel": "web", "amr": amr}}); err != nil {
			return nil, "", err
		}
		s.notifyMsg(ctx, notify.Message{Event: audit.TAuthBreakGlass, Severity: audit.SevHigh, To: []string{notify.ToAuditors},
			Title: "Break-glass login", Body: fmt.Sprintf("Break-glass account %s signed in from %s while SSO-only mode is on.", u.Name, ip)})
	}
	data := map[string]any{"channel": "web", "amr": amr}
	if len(flags) > 0 {
		data["restricted"] = flags
	}
	if _, err := s.emit(ctx, audit.Event{Type: audit.TAuthSuccess, Actor: actor, Outcome: audit.OutcomeSuccess, Data: data}); err != nil {
		return nil, "", err
	}
	s.succeeded(u.Name, ip)
	return s.CreateSession(ctx, NewSessionParams{User: u, Method: method, ACR: acr, AMR: amr, IP: ip, UserAgent: ua, Flags: flags})
}

func (s *Service) verifyTOTP(ctx context.Context, userID, code string) bool {
	factors, err := s.st.ListMFAFactors(ctx, userID)
	if err != nil {
		return false
	}
	for _, f := range factors {
		if f.Kind != store.MFATOTP {
			continue
		}
		pt, err := s.box.Open(mfaPurpose(f.ID), f.DataEnc)
		if err != nil {
			continue
		}
		var d totpData
		if json.Unmarshal(pt, &d) != nil {
			continue
		}
		step, ok := checkTOTP(d.Secret, code, s.now(), d.LastStep)
		if !ok {
			continue
		}
		d.LastStep = step
		if testHookTOTPBeforeStore != nil {
			testHookTOTPBeforeStore()
		}
		enc, err := s.box.Seal(mfaPurpose(f.ID), encodeTOTP(d))
		if err != nil {
			return false
		}
		// persisting the step is what makes the code single-use; fail closed if it cannot be stored.
		// The update is a compare-and-swap on the ciphertext that was read: of two parallel requests
		// with the same code only one can win.
		if err := s.st.SwapMFAFactorData(ctx, f.ID, f.DataEnc, enc, s.now()); err != nil {
			return false
		}
		return true
	}
	return false
}

// testHookTOTPBeforeStore lets tests interleave a second verification between check and store.
var testHookTOTPBeforeStore func()

func mfaPurpose(id string) string { return "mfa:" + id }

// ---------- re-auth ----------

// Reauth refreshes auth_time of a local session after verifying the password (and second factor if
// enrolled) or a passkey assertion alone.
func (s *Service) Reauth(ctx context.Context, sess *Session, password, totpCode string, assertion *Assertion, ip netip.Addr) error {
	u := sess.User
	if u.Source != core.SourceLocal {
		return ErrUseSSO
	}
	if !s.AllowIP(ip) {
		return ErrRateLimited
	}
	if err := s.gate(ctx, u.Name, u.BreakGlass, ip); err != nil {
		return err
	}
	factors, err := s.st.ListMFAFactors(ctx, u.ID)
	if err != nil {
		return err
	}
	ok := false
	var amr []string
	switch {
	case assertion != nil:
		if _, err := s.finishUserAssertion(ctx, u, flowSession, assertion); err == nil {
			ok, amr = true, []string{"hwk"}
		}
	case password != "":
		ok = VerifyPassword(u.PasswordHash, password)
		amr = []string{"pwd"}
		if ok && len(factors) > 0 {
			ok = totpCode != "" && s.verifyTOTP(ctx, u.ID, totpCode)
			amr = append(amr, "otp")
		}
	}
	actor := ActorFor(sess.Identity)
	if !ok {
		s.failed(u.Name, u.BreakGlass, ip)
		_, _ = s.emit(ctx, audit.Event{Type: audit.TAuthFailure, Severity: audit.SevNotice, Actor: actor, Outcome: audit.OutcomeFailure, Data: map[string]any{"reason": "reauth_failed", "channel": "web"}})
		return ErrInvalidCredentials
	}
	if _, err := s.emit(ctx, audit.Event{Type: audit.TAuthSuccess, Actor: actor, Outcome: audit.OutcomeSuccess, Data: map[string]any{"channel": "web", "reauth": true, "amr": amr}}); err != nil {
		return err
	}
	s.succeeded(u.Name, ip)
	sess.Identity.AMR = amr // the factors of the latest authentication
	return s.touchAuth(ctx, sess, s.now())
}

func (s *Service) touchAuth(ctx context.Context, sess *Session, at time.Time) error {
	sess.Identity.AuthTime = at
	b, _ := json.Marshal(sess.Identity)
	if err := s.st.UpdateWebSessionAuth(ctx, sess.Record.IDHash, at, string(b)); err != nil {
		return err
	}
	sess.Record.AuthTime = at
	return nil
}

// ---------- MFA enrollment ----------

// TOTPEnrollment is the answer to totp/begin.
type TOTPEnrollment struct {
	Secret     string `json:"secret"`
	OTPAuthURL string `json:"otpauth_url"`
	EnrollID   string `json:"enroll_id"`
}

// BeginTOTP starts a TOTP enrollment for user.
func (s *Service) BeginTOTP(ctx context.Context, u *core.User) (*TOTPEnrollment, error) {
	secret, url, err := NewTOTPKey(s.issuer(), u.Name)
	if err != nil {
		return nil, err
	}
	id := ids.HexToken(16)
	s.mu.Lock()
	s.gcLocked()
	s.enrolls[id] = &totpEnroll{userID: u.ID, secret: secret, expires: s.now().Add(10 * time.Minute)}
	s.mu.Unlock()
	return &TOTPEnrollment{Secret: secret, OTPAuthURL: url, EnrollID: id}, nil
}

// FinishTOTP verifies the first code and stores the factor.
func (s *Service) FinishTOTP(ctx context.Context, actor *core.Identity, u *core.User, enrollID, code, name string) (*store.MFAFactor, error) {
	s.mu.Lock()
	e, ok := s.enrolls[enrollID]
	if ok && (e.userID != u.ID || s.now().After(e.expires)) {
		ok = false
	}
	s.mu.Unlock()
	if !ok {
		return nil, ErrNotFound
	}
	step, valid := checkTOTP(e.secret, code, s.now(), 0)
	if !valid {
		return nil, ErrInvalidCredentials
	}
	s.mu.Lock()
	delete(s.enrolls, enrollID)
	s.mu.Unlock()
	if name == "" {
		name = "Authenticator app"
	}
	return s.addFactor(ctx, actor, u, store.MFATOTP, name, encodeTOTP(totpData{Secret: e.secret, LastStep: step}))
}

func (s *Service) addFactor(ctx context.Context, actor *core.Identity, u *core.User, kind, name string, data []byte) (*store.MFAFactor, error) {
	f := &store.MFAFactor{ID: store.NewMFAFactorID(), UserID: u.ID, Kind: kind, Name: truncate(name, 64), CreatedAt: s.now().UTC()}
	enc, err := s.box.Seal(mfaPurpose(f.ID), data)
	if err != nil {
		return nil, err
	}
	f.DataEnc = enc
	a := audit.Actor{Kind: audit.ActorSystem, Name: "setup"}
	if actor != nil {
		a = ActorFor(actor)
	}
	if _, err := s.emit(ctx, audit.Event{Type: audit.TUserChanged, Actor: a, Subject: &audit.Subject{Kind: "user", ID: u.ID, Name: u.Name},
		Outcome: audit.OutcomeSuccess, Data: map[string]any{"action": "mfa.added", "kind": kind, "factor_id": f.ID}}); err != nil {
		return nil, err
	}
	if err := s.st.CreateMFAFactor(ctx, f); err != nil {
		return nil, err
	}
	return f, nil
}

// DeleteFactor removes a factor. Local admins cannot remove their last factor.
func (s *Service) DeleteFactor(ctx context.Context, actor *core.Identity, u *core.User, id string) error {
	f, err := s.st.GetMFAFactor(ctx, id)
	if err != nil || f.UserID != u.ID {
		return ErrNotFound
	}
	all, err := s.st.ListMFAFactors(ctx, u.ID)
	if err != nil {
		return err
	}
	if len(all) == 1 && u.Source == core.SourceLocal && s.isStaff(ctx, u) {
		return fmt.Errorf("%w: administrators and auditors must keep at least one second factor", ErrConflict)
	}
	if _, err := s.emit(ctx, audit.Event{Type: audit.TUserChanged, Severity: audit.SevNotice, Actor: ActorFor(actor), Subject: &audit.Subject{Kind: "user", ID: u.ID, Name: u.Name},
		Outcome: audit.OutcomeSuccess, Data: map[string]any{"action": "mfa.removed", "kind": f.Kind, "factor_id": f.ID}}); err != nil {
		return err
	}
	return s.st.DeleteMFAFactor(ctx, u.ID, id)
}

// UpgradeEnrollment replaces a restricted enrollment session by a full one once a factor exists.
func (s *Service) UpgradeEnrollment(ctx context.Context, sess *Session, ip netip.Addr, ua string) (*Session, string, error) {
	if !sess.Enrollment() {
		return nil, "", nil
	}
	factors, err := s.st.ListMFAFactors(ctx, sess.User.ID)
	if err != nil || len(factors) == 0 {
		return nil, "", err
	}
	if err := s.st.DeleteWebSession(ctx, sess.Record.IDHash); err != nil {
		return nil, "", err
	}
	amr := append(append([]string{}, sess.Identity.AMR...), "mfa")
	return s.CreateSession(ctx, NewSessionParams{User: sess.User, Method: sess.Identity.Method, ACR: "mfa", AMR: amr, IP: ip, UserAgent: ua, AuthTime: s.now()})
}

// MFASummary returns {totp: bool, passkeys: n} for Me.
func (s *Service) MFASummary(ctx context.Context, userID string) (bool, int) {
	fs, _ := s.st.ListMFAFactors(ctx, userID)
	totp, n := false, 0
	for _, f := range fs {
		if f.Kind == store.MFATOTP {
			totp = true
		} else {
			n++
		}
	}
	return totp, n
}

// ---------- helpers ----------

// BoolSetting reads a boolean setting with default.
func (s *Service) BoolSetting(ctx context.Context, key string, def bool) bool {
	var v bool
	if err := s.st.GetSetting(ctx, key, &v); err != nil {
		return def
	}
	return v
}

func (s *Service) emit(ctx context.Context, e audit.Event) (audit.Event, error) {
	if e.Severity == "" {
		e.Severity = audit.SevInfo
	}
	return s.audit.Emit(ctx, e)
}

func (s *Service) notifyMsg(ctx context.Context, m notify.Message) {
	if s.notify != nil {
		s.notify.Notify(ctx, m)
	}
}

func (s *Service) issuer() string {
	u, err := url.Parse(s.cfg.PublicURL)
	if err != nil || u.Hostname() == "" {
		return "Ferret"
	}
	return "Ferret (" + u.Hostname() + ")"
}

func (s *Service) gcLocked() {
	now := s.now()
	for k, v := range s.mfa {
		if now.After(v.expires) {
			delete(s.mfa, k)
		}
	}
	for k, v := range s.flows {
		if now.After(v.expires) {
			delete(s.flows, k)
		}
	}
	for k, v := range s.enrolls {
		if now.After(v.expires) {
			delete(s.enrolls, k)
		}
	}
}

// ActorFor converts an identity into an audit actor.
func ActorFor(id *core.Identity) audit.Actor {
	if id == nil {
		return audit.Actor{Kind: audit.ActorAnonymous}
	}
	a := audit.Actor{Kind: audit.ActorUser, ID: id.UserID, Name: id.UserName, Auth: id.Method, ACR: id.ACR}
	if id.SourceIP.IsValid() {
		a.IP = id.SourceIP.String()
	}
	if id.TokenID != "" {
		a.Auth = core.AuthAPIToken + ":" + id.TokenID // token id, never the secret
	}
	return a
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
