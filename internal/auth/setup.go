package auth

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/devpatf/ferret/internal/audit"
	"github.com/devpatf/ferret/internal/core"
	"github.com/devpatf/ferret/internal/ids"
	"github.com/devpatf/ferret/internal/store"
)

type setupState struct {
	tokenHash string
	pending   map[string]*setupPending
}

type setupPending struct {
	username   string
	userID     string
	totpSecret string
	flowID     string
	expires    time.Time
}

// SetupBeginResult is returned by /api/v1/setup/begin.
type SetupBeginResult struct {
	SetupID  string          `json:"setup_id"`
	TOTP     *TOTPEnrollment `json:"totp"`
	WebAuthn *FlowOptions    `json:"webauthn"`
}

// SetupRequired reports whether no user exists yet.
func (s *Service) SetupRequired(ctx context.Context) bool {
	n, err := s.st.CountUsers(ctx)
	return err == nil && n == 0
}

// InitSetup generates the one-time setup token if no user exists. It returns the setup URL (to be
// logged once at startup) or "" if setup is not needed.
func (s *Service) InitSetup(ctx context.Context) (string, error) {
	if !s.SetupRequired(ctx) {
		return "", nil
	}
	tok := ids.Secret(20)
	s.mu.Lock()
	s.setup = &setupState{tokenHash: ids.HashSecret(tok), pending: map[string]*setupPending{}}
	s.mu.Unlock()
	u := strings.TrimRight(s.cfg.PublicURL, "/") + "/setup?token=" + tok
	s.log.Warn("no users exist yet: open the setup URL to create the first administrator", "url", u)
	return u, nil
}

func (s *Service) checkSetupToken(tok string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.setup != nil && tok != "" && subtle.ConstantTimeCompare([]byte(ids.HashSecret(tok)), []byte(s.setup.tokenHash)) == 1
}

// SetupBegin validates the token and prepares TOTP and passkey enrollment for the first admin.
func (s *Service) SetupBegin(ctx context.Context, token, username string, ip netip.Addr) (*SetupBeginResult, error) {
	if !s.AllowIP(ip) {
		return nil, ErrRateLimited
	}
	if !s.SetupRequired(ctx) || !s.checkSetupToken(token) {
		return nil, ErrForbidden
	}
	username = strings.TrimSpace(username)
	if !usernameRe.MatchString(username) {
		return nil, fmt.Errorf("%w: invalid user name", ErrBadRequest)
	}
	sp := &setupPending{username: username, userID: ids.New(ids.User), expires: s.now().Add(15 * time.Minute)}
	secret, url, err := NewTOTPKey(s.issuer(), username)
	if err != nil {
		return nil, err
	}
	sp.totpSecret = secret
	var opts *FlowOptions
	if s.PasskeysAvailable() { // without a domain in public_url only TOTP can be enrolled
		w := &waUser{id: []byte(sp.userID), name: username, display: username}
		if opts, err = s.beginRegistration(w, flowSetup, sp.userID); err != nil {
			return nil, err
		}
		sp.flowID = opts.FlowID
	}
	id := ids.HexToken(16)
	s.mu.Lock()
	for k, v := range s.setup.pending {
		if s.now().After(v.expires) {
			delete(s.setup.pending, k)
		}
	}
	s.setup.pending[id] = sp
	s.mu.Unlock()
	return &SetupBeginResult{SetupID: id, TOTP: &TOTPEnrollment{Secret: secret, OTPAuthURL: url}, WebAuthn: opts}, nil
}

// SetupFinish creates the first admin (password + TOTP code or passkey registration) and logs in.
func (s *Service) SetupFinish(ctx context.Context, token, setupID, password, totpCode string, reg *Assertion, ip netip.Addr, ua string) (*LoginResult, error) {
	if !s.AllowIP(ip) {
		return nil, ErrRateLimited
	}
	if !s.checkSetupToken(token) {
		return nil, ErrForbidden
	}
	s.mu.Lock()
	sp, ok := s.setup.pending[setupID]
	s.mu.Unlock()
	if !ok || s.now().After(sp.expires) {
		return nil, ErrNotFound
	}
	if err := CheckPasswordPolicy(password); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBadRequest, err)
	}
	var kind, name string
	var data []byte
	amr := []string{"pwd"}
	switch {
	case totpCode != "":
		step, ok := checkTOTP(sp.totpSecret, totpCode, s.now(), 0)
		if !ok {
			return nil, ErrInvalidCredentials
		}
		kind, name, data = store.MFATOTP, "Authenticator app", encodeTOTP(totpData{Secret: sp.totpSecret, LastStep: step})
		amr = append(amr, "otp")
	case reg != nil:
		f, ok := s.takeFlow(reg.FlowID, flowSetup)
		if !ok || f.userID != sp.userID {
			return nil, ErrInvalidCredentials
		}
		w := &waUser{id: []byte(sp.userID), name: sp.username, display: sp.username}
		cred, err := s.createCredential(w, f, reg)
		if err != nil {
			return nil, err
		}
		data, _ = json.Marshal(cred)
		kind, name = store.MFAWebAuthn, "Passkey"
		amr = append(amr, "hwk")
	default:
		return nil, fmt.Errorf("%w: a TOTP code or a passkey is required", ErrBadRequest)
	}
	hash, err := HashPassword(password)
	if err != nil {
		return nil, err
	}
	// serialise: only the very first finish may create the admin
	s.setupMu.Lock()
	defer s.setupMu.Unlock()
	if !s.SetupRequired(ctx) {
		return nil, ErrForbidden
	}
	u := &core.User{ID: sp.userID, Name: sp.username, Source: core.SourceLocal, Status: core.UserActive, PasswordHash: hash}
	actor := audit.Actor{Kind: audit.ActorSystem, Name: "setup", IP: ip.String()}
	if _, err := s.emit(ctx, audit.Event{Type: audit.TUserChanged, Severity: audit.SevHigh, Actor: actor, Subject: &audit.Subject{Kind: "user", ID: u.ID, Name: u.Name},
		Outcome: audit.OutcomeSuccess, Data: map[string]any{"action": "setup.first_admin", "mfa": kind}}); err != nil {
		return nil, err
	}
	if err := s.st.CreateUser(ctx, u); err != nil {
		return nil, err
	}
	if err := s.st.BindRole(ctx, core.RoleAdmin, "user", u.ID); err != nil {
		return nil, err
	}
	if _, err := s.addFactor(ctx, nil, u, kind, name, data); err != nil {
		return nil, err
	}
	s.mu.Lock()
	s.setup = nil
	s.mu.Unlock()
	sess, cookie, err := s.finishLocal(ctx, u, core.AuthPassword, "mfa", amr, ip, ua, nil, false)
	if err != nil {
		return nil, err
	}
	return &LoginResult{Session: sess, Cookie: cookie}, nil
}
