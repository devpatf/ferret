package api

import (
	"net/http"
	"net/url"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/devpatf/ferret/internal/auth"
	"github.com/devpatf/ferret/internal/buildinfo"
	"github.com/devpatf/ferret/internal/config"
	"github.com/devpatf/ferret/internal/core"
)

type systemInfo struct {
	Version       string              `json:"version"`
	SSHHost       string              `json:"ssh_host"`
	JumpSuffix    string              `json:"jump_suffix"`
	PublicURL     string              `json:"public_url"`
	Providers     []auth.ProviderInfo `json:"providers"`
	LocalLogin    bool                `json:"local_login"`
	PasskeyLogin  bool                `json:"passkey_login"`
	SetupRequired bool                `json:"setup_required"`
}

func (s *Server) system(w http.ResponseWriter, r *http.Request) {
	ssoOnly := s.o.Auth.BoolSetting(r.Context(), "security.sso_only", false)
	writeJSON(w, http.StatusOK, systemInfo{
		Version: buildinfo.Version, SSHHost: s.cfg.SSHHost(), JumpSuffix: s.cfg.JumpSuffix, PublicURL: s.cfg.PublicURL,
		Providers: s.o.Auth.OIDC.Providers(), LocalLogin: !ssoOnly, PasskeyLogin: !ssoOnly && s.o.Auth.PasskeysAvailable(),
		SetupRequired: s.o.Auth.SetupRequired(r.Context()),
	})
}

// Me is the current principal (contracts §5).
type Me struct {
	User      *core.User `json:"user"`
	Groups    []string   `json:"groups"`
	Roles     []string   `json:"roles"`
	Method    string     `json:"method"`
	AuthTime  time.Time  `json:"auth_time"`
	CSRFToken string     `json:"csrf_token"`
	MFA       struct {
		TOTP     bool `json:"totp"`
		Passkeys int  `json:"passkeys"`
	} `json:"mfa"`
	Approver              bool `json:"approver"`
	MFAEnrollmentRequired bool `json:"mfa_enrollment_required"`
}

func (s *Server) meFor(r *http.Request, sess *auth.Session, id *core.Identity, u *core.User) *Me {
	m := &Me{User: u, Groups: id.Groups, Roles: id.Roles, Method: id.Method, AuthTime: id.AuthTime}
	if m.Groups == nil {
		m.Groups = []string{}
	}
	if m.Roles == nil {
		m.Roles = []string{}
	}
	if sess != nil {
		m.CSRFToken = sess.Record.CSRF
		m.MFAEnrollmentRequired = sess.Enrollment()
	}
	m.MFA.TOTP, m.MFA.Passkeys = s.o.Auth.MFASummary(r.Context(), u.ID)
	m.Approver = s.o.JIT.IsApprover(r.Context(), id)
	return m
}

func (s *Server) me(w http.ResponseWriter, r *http.Request) {
	p := pr(r)
	writeJSON(w, http.StatusOK, s.meFor(r, p.sess, p.id, p.user))
}

// loginDone answers a successful login result (session cookie + Me) or the MFA challenge.
func (s *Server) loginDone(w http.ResponseWriter, r *http.Request, res *auth.LoginResult) {
	if res.MFA != nil {
		writeJSON(w, http.StatusOK, res.MFA)
		return
	}
	s.setSession(w, r, res.Cookie)
	writeJSON(w, http.StatusOK, s.meFor(r, res.Session, res.Session.Identity, res.Session.User))
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decode(r, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	if len(req.Username) > 128 || len(req.Password) > 1024 {
		s.fail(w, r, auth.ErrInvalidCredentials)
		return
	}
	res, err := s.o.Auth.Login(r.Context(), req.Username, req.Password, pr(r).ip, r.UserAgent())
	s.metrics.webAuth("password", err)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.loginDone(w, r, res)
}

func (s *Server) mfa(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Token    string          `json:"mfa_token"`
		TOTP     string          `json:"totp"`
		WebAuthn *auth.Assertion `json:"webauthn"`
	}
	if err := decode(r, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	res, err := s.o.Auth.CompleteMFA(r.Context(), req.Token, req.TOTP, req.WebAuthn, pr(r).ip, r.UserAgent())
	s.metrics.webAuth("mfa", err)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.loginDone(w, r, res)
}

func (s *Server) passkeyBegin(w http.ResponseWriter, r *http.Request) {
	opts, err := s.o.Auth.BeginPasskeyLogin(pr(r).ip)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, opts)
}

func (s *Server) passkeyFinish(w http.ResponseWriter, r *http.Request) {
	var req auth.Assertion
	if err := decode(r, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	res, err := s.o.Auth.FinishPasskeyLogin(r.Context(), &req, pr(r).ip, r.UserAgent())
	s.metrics.webAuth("passkey", err)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.loginDone(w, r, res)
}

func (s *Server) setupBegin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Token    string `json:"token"`
		Username string `json:"username"`
	}
	if err := decode(r, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	res, err := s.o.Auth.SetupBegin(r.Context(), req.Token, req.Username, pr(r).ip)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) setupFinish(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Token    string          `json:"token"`
		SetupID  string          `json:"setup_id"`
		Password string          `json:"password"`
		TOTP     string          `json:"totp"`
		WebAuthn *auth.Assertion `json:"webauthn"`
	}
	if err := decode(r, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	res, err := s.o.Auth.SetupFinish(r.Context(), req.Token, req.SetupID, req.Password, req.TOTP, req.WebAuthn, pr(r).ip, r.UserAgent())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.loginDone(w, r, res)
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	p := pr(r)
	if p.sess == nil {
		writeErr(w, http.StatusBadRequest, CodeBadRequest, "not a browser session")
		return
	}
	if err := s.o.Auth.Logout(r.Context(), p.sess); err != nil {
		s.fail(w, r, err)
		return
	}
	http.SetCookie(w, s.o.Auth.Cookie("", -1))
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) reauth(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Password string          `json:"password"`
		TOTP     string          `json:"totp"`
		WebAuthn *auth.Assertion `json:"webauthn"`
	}
	if err := decodeOptional(r, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	p := pr(r)
	if err := s.o.Auth.Reauth(r.Context(), p.sess, req.Password, req.TOTP, req.WebAuthn, p.ip); err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, s.meFor(r, p.sess, p.id, p.user))
}

func (s *Server) sessionWebAuthnBegin(w http.ResponseWriter, r *http.Request) {
	opts, err := s.o.Auth.BeginSessionAssertion(r.Context(), pr(r).user)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, opts)
}

// ---------- OIDC ----------

func (s *Server) loginRedirect(w http.ResponseWriter, r *http.Request, code string) {
	http.Redirect(w, r, "/login?error="+url.QueryEscape(code), http.StatusFound)
}

func (s *Server) oidcStart(w http.ResponseWriter, r *http.Request) {
	p := pr(r)
	if !s.o.Auth.AllowIP(p.ip) {
		s.loginRedirect(w, r, CodeRateLimited)
		return
	}
	reauth := r.URL.Query().Get("reauth") == "1"
	res, err := s.o.Auth.OIDC.Start(r.Context(), chi.URLParam(r, "provider"), r.URL.Query().Get("return_to"), reauth, p.sess)
	if err != nil {
		s.log.Warn("oidc start failed", "provider", chi.URLParam(r, "provider"), "err", err)
		s.loginRedirect(w, r, "sso_unavailable")
		return
	}
	http.SetCookie(w, res.BindCookie)
	http.Redirect(w, r, res.RedirectURL, http.StatusFound)
}

func (s *Server) oidcCallback(w http.ResponseWriter, r *http.Request) {
	p := pr(r)
	q := r.URL.Query()
	bind := ""
	if c, err := r.Cookie(auth.OIDCBindCookie); err == nil {
		bind = c.Value
	}
	http.SetCookie(w, &http.Cookie{Name: auth.OIDCBindCookie, Path: "/auth/oidc/", MaxAge: -1, HttpOnly: true, Secure: !s.cfg.Dev, SameSite: http.SameSiteLaxMode})
	res, err := s.o.Auth.OIDC.Callback(r.Context(), chi.URLParam(r, "provider"), q.Get("state"), q.Get("code"), q.Get("error"), bind, p.ip, r.UserAgent())
	s.metrics.webAuth("oidc", err)
	if err != nil {
		code := "sso_failed"
		switch {
		case isErr(err, auth.ErrForbidden):
			code = "sso_forbidden"
		case isErr(err, auth.ErrReauthRequired):
			code = "reauth_not_fresh"
		}
		s.loginRedirect(w, r, code)
		return
	}
	if res.OldSession != "" {
		_ = s.st.DeleteWebSession(r.Context(), res.OldSession)
	}
	http.SetCookie(w, s.o.Auth.Cookie(res.Cookie, config.WebSessionTTL))
	http.Redirect(w, r, res.ReturnTo, http.StatusFound)
}

func (s *Server) oidcBackchannel(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		writeErr(w, http.StatusBadRequest, CodeBadRequest, "invalid form")
		return
	}
	tok := r.PostForm.Get("logout_token")
	if tok == "" {
		writeErr(w, http.StatusBadRequest, CodeBadRequest, "logout_token required")
		return
	}
	if err := s.o.Auth.OIDC.Backchannel(r.Context(), chi.URLParam(r, "provider"), tok); err != nil {
		if isErr(err, auth.ErrBadRequest) || isErr(err, auth.ErrNotFound) {
			writeErr(w, http.StatusBadRequest, CodeBadRequest, "invalid logout token")
			return
		}
		s.fail(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
}
