package api

import (
	"context"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/devpatf/ferret/internal/audit"
	"github.com/devpatf/ferret/internal/auth"
	"github.com/devpatf/ferret/internal/config"
	"github.com/devpatf/ferret/internal/core"
)

func TestLocalLoginTOTPAndEnrollment(t *testing.T) {
	h := newHarness(t)
	h.user("alice", core.RoleAdmin)
	c := h.client()
	r := c.do("POST", "/api/v1/auth/login", map[string]string{"username": "alice", "password": h.passwd})
	if r.Code != 200 {
		t.Fatalf("%d %s", r.Code, r.Body)
	}
	me := c.adopt(r)
	if me["mfa_enrollment_required"] != true {
		t.Fatalf("admin without MFA must enroll: %v", me)
	}
	enrollCookie := c.cookie
	if r = c.do("GET", "/api/v1/targets", nil); r.Code != 403 || r.errCode() != CodeMFARequired {
		t.Fatalf("enrollment session must be restricted: %d %s", r.Code, r.Body)
	}
	r = c.do("POST", "/api/v1/me/mfa/totp/begin", nil)
	var e auth.TOTPEnrollment
	r.json(&e)
	h.totps["alice"] = e.Secret
	if r = c.do("POST", "/api/v1/me/mfa/totp/finish", map[string]string{"enroll_id": e.EnrollID, "code": "000000"}); r.Code != 401 {
		t.Fatalf("wrong enrollment code: %d", r.Code)
	}
	r = c.do("POST", "/api/v1/me/mfa/totp/finish", map[string]string{"enroll_id": e.EnrollID, "code": h.code("alice")})
	if r.Code != 200 {
		t.Fatalf("%d %s", r.Code, r.Body)
	}
	me = c.adopt(r)
	if me["mfa_enrollment_required"] != false || c.cookie == enrollCookie {
		t.Fatal("session must be upgraded with a fresh cookie")
	}
	if r = c.do("GET", "/api/v1/targets", nil); r.Code != 200 {
		t.Fatalf("full session: %d %s", r.Code, r.Body)
	}
	old := &client{h: h, cookie: enrollCookie, ip: c.ip}
	if r = old.do("GET", "/api/v1/me", nil); r.Code != 401 {
		t.Fatalf("enrollment cookie must be dead: %d", r.Code)
	}

	// logout invalidates the session
	cookie := c.cookie
	if r = c.do("POST", "/api/v1/auth/logout", nil); r.Code != 204 {
		t.Fatalf("logout %d", r.Code)
	}
	if r = (&client{h: h, cookie: cookie, ip: c.ip}).do("GET", "/api/v1/me", nil); r.Code != 401 {
		t.Fatalf("after logout: %d", r.Code)
	}

	// second login requires the TOTP code; the code used at enrollment is rejected (replay)
	c = h.client()
	r = c.do("POST", "/api/v1/auth/login", map[string]string{"username": "alice", "password": h.passwd})
	var ch map[string]any
	r.json(&ch)
	if ch["mfa_required"] != true {
		t.Fatalf("expected MFA challenge: %v", ch)
	}
	if _, ok := ch["csrf_token"]; ok {
		t.Fatal("no session before the second factor")
	}
	if r = c.do("POST", "/api/v1/auth/mfa", map[string]any{"mfa_token": ch["mfa_token"], "totp": h.code("alice")}); r.Code != 401 {
		t.Fatalf("replayed TOTP code accepted: %d", r.Code)
	}
	h.clock.Advance(31 * time.Second)
	if r = c.do("POST", "/api/v1/auth/mfa", map[string]any{"mfa_token": ch["mfa_token"], "totp": h.code("alice")}); r.Code != 200 {
		t.Fatalf("mfa: %d %s", r.Code, r.Body)
	}
	if h.aud.count(audit.TAuthSuccess) < 2 || h.aud.count(audit.TAuthFailure) < 1 {
		t.Fatalf("events: %v", h.aud.Types())
	}
}

func TestLockoutAndNoEnumeration(t *testing.T) {
	h := newHarness(t)
	h.user("bob")
	c := h.client()
	unknown := c.do("POST", "/api/v1/auth/login", map[string]string{"username": "nobody", "password": "wrong-password-123"})
	wrong := c.do("POST", "/api/v1/auth/login", map[string]string{"username": "bob", "password": "wrong-password-123"})
	if unknown.Code != 401 || wrong.Code != 401 || unknown.Body.String() != wrong.Body.String() {
		t.Fatalf("responses differ: %s / %s", unknown.Body, wrong.Body)
	}
	for i := 0; i < 4; i++ {
		c.do("POST", "/api/v1/auth/login", map[string]string{"username": "bob", "password": "wrong-password-123"})
	}
	r := c.do("POST", "/api/v1/auth/login", map[string]string{"username": "bob", "password": h.passwd})
	if r.Code != 429 {
		t.Fatalf("expected lockout, got %d %s", r.Code, r.Body)
	}
	h.clock.Advance(2 * time.Minute)
	if r = c.do("POST", "/api/v1/auth/login", map[string]string{"username": "bob", "password": h.passwd}); r.Code != 200 {
		t.Fatalf("after lockout: %d %s", r.Code, r.Body)
	}
}

func TestCSRFAndOrigin(t *testing.T) {
	h := newHarness(t)
	h.user("bob")
	c := h.login("bob")
	c.noCSRF = true
	r := c.do("POST", "/api/v1/me/keys", map[string]string{"public_key": "x"})
	if r.Code != 403 || !strings.Contains(r.Body.String(), "CSRF") {
		t.Fatalf("missing CSRF: %d %s", r.Code, r.Body)
	}
	c.noCSRF = false
	c.origin = "https://evil.example.net"
	if r = c.do("POST", "/api/v1/me/keys", map[string]string{"public_key": "x"}); r.Code != 403 {
		t.Fatalf("cross origin: %d", r.Code)
	}
	// login CSRF is blocked by the origin check too
	anon := h.client()
	anon.origin = "https://evil.example.net"
	if r = anon.do("POST", "/api/v1/auth/login", map[string]string{"username": "bob", "password": h.passwd}); r.Code != 403 {
		t.Fatalf("cross-origin login: %d", r.Code)
	}
}

func TestSessionExpiryAndIdle(t *testing.T) {
	h := newHarness(t)
	h.user("bob")
	c := h.login("bob")
	for i := 0; i < 7; i++ { // stay active (idle timeout 2h) until the 12h absolute limit
		h.clock.Advance(100 * time.Minute)
		if r := c.do("GET", "/api/v1/me", nil); r.Code != 200 {
			t.Fatalf("active session expired early at step %d: %d", i, r.Code)
		}
	}
	h.clock.Advance(2 * time.Hour)
	if r := c.do("GET", "/api/v1/me", nil); r.Code != 401 {
		t.Fatalf("12h limit: %d", r.Code)
	}
	c = h.login("bob")
	h.clock.Advance(auth.IdleTimeout + time.Minute)
	if r := c.do("GET", "/api/v1/me", nil); r.Code != 401 {
		t.Fatalf("idle: %d", r.Code)
	}
}

func TestReauth(t *testing.T) {
	h := newHarness(t)
	h.user("alice", core.RoleAdmin)
	c := h.login("alice")
	body := map[string]any{"name": "ci", "scopes": []string{"read"}, "expires_in": "24h"}
	if r := c.do("POST", "/api/v1/me/tokens", body); r.Code != 201 {
		t.Fatalf("fresh login may create tokens: %d %s", r.Code, r.Body)
	}
	h.clock.Advance(config.ReauthWindow + time.Minute)
	r := c.do("POST", "/api/v1/me/tokens", body)
	if r.Code != 403 || r.errCode() != CodeReauth {
		t.Fatalf("expected reauth_required: %d %s", r.Code, r.Body)
	}
	if r = c.do("POST", "/api/v1/auth/reauth", map[string]string{"password": h.passwd}); r.Code != 401 {
		t.Fatalf("admin re-auth without TOTP: %d", r.Code)
	}
	h.clock.Advance(31 * time.Second)
	if r = c.do("POST", "/api/v1/auth/reauth", map[string]string{"password": h.passwd, "totp": h.code("alice")}); r.Code != 200 {
		t.Fatalf("reauth: %d %s", r.Code, r.Body)
	}
	r = c.do("POST", "/api/v1/me/tokens", body)
	if r.Code != 201 {
		t.Fatalf("after reauth: %d %s", r.Code, r.Body)
	}
	var tr struct {
		Secret string `json:"secret"`
	}
	r.json(&tr)
	// tokens never satisfy R and never exceed scopes
	tc := &client{h: h, bearer: tr.Secret, ip: "198.51.100.7:1"}
	if r = tc.do("GET", "/api/v1/targets", nil); r.Code != 200 {
		t.Fatalf("read token: %d %s", r.Code, r.Body)
	}
	if r = tc.do("POST", "/api/v1/targets", map[string]any{"name": "db01", "address": "192.0.2.10"}); r.Code != 403 {
		t.Fatalf("read token must not write: %d", r.Code)
	}
	if r = tc.do("DELETE", "/api/v1/users/x", nil); r.Code != 403 {
		t.Fatalf("token on R endpoint: %d", r.Code)
	}
}

func TestBreakGlassSSOOnly(t *testing.T) {
	h := newHarness(t)
	admin := h.user("alice", core.RoleAdmin)
	bg := h.user("carol")
	bg.BreakGlass = true
	_ = h.st.UpdateUser(context.Background(), bg)
	h.user("bob")
	_ = h.st.SetSetting(context.Background(), "security.sso_only", true)
	_ = admin
	c := h.client()
	if r := c.do("POST", "/api/v1/auth/login", map[string]string{"username": "bob", "password": h.passwd}); r.Code != 401 {
		t.Fatalf("sso_only must block local login: %d", r.Code)
	}
	if r := c.do("POST", "/api/v1/auth/login", map[string]string{"username": "carol", "password": h.passwd}); r.Code != 200 {
		t.Fatalf("break-glass: %d %s", r.Code, r.Body)
	}
	if h.aud.count(audit.TAuthBreakGlass) != 1 || !contains(h.notes.events(), audit.TAuthBreakGlass) {
		t.Fatalf("break-glass must be audited and notified: %v %v", h.aud.Types(), h.notes.events())
	}
	var sys systemInfo
	h.client().do("GET", "/api/v1/system", nil).json(&sys)
	if sys.LocalLogin {
		t.Fatal("system must report local_login=false")
	}
	// at most two break-glass accounts
	ac := h.login("carol")
	_ = ac
	ad := h.loginAdminDirect("alice")
	r := ad.do("POST", "/api/v1/users", map[string]any{"name": "dave", "password": "another long password", "break_glass": true})
	if r.Code != 201 {
		t.Fatalf("second break-glass: %d %s", r.Code, r.Body)
	}
	r = ad.do("POST", "/api/v1/users", map[string]any{"name": "erin", "password": "another long password", "break_glass": true})
	if r.Code != 409 {
		t.Fatalf("third break-glass must fail: %d %s", r.Code, r.Body)
	}
}

// loginAdminDirect creates a session for a user without the password flow (for tests that run
// with sso_only on).
func (h *harness) loginAdminDirect(name string) *client {
	u, _ := h.st.GetUserByName(context.Background(), name)
	sess, cookie, err := h.auth.CreateSession(context.Background(), auth.NewSessionParams{User: u, Method: core.AuthPassword, ACR: "mfa", IP: netip.MustParseAddr("203.0.113.9")})
	if err != nil {
		h.t.Fatal(err)
	}
	return &client{h: h, cookie: cookie, csrf: sess.Record.CSRF, ip: "203.0.113.9:1", origin: origin}
}

func TestSetupFlow(t *testing.T) {
	h := newHarness(t)
	var sys systemInfo
	h.client().do("GET", "/api/v1/system", nil).json(&sys)
	if !sys.SetupRequired {
		t.Fatal("setup must be required")
	}
	u, err := h.auth.InitSetup(context.Background())
	if err != nil || !strings.Contains(u, "/setup?token=") {
		t.Fatalf("%q %v", u, err)
	}
	tok := u[strings.Index(u, "token=")+6:]
	c := h.client()
	if r := c.do("POST", "/api/v1/setup/begin", map[string]string{"token": "wrong", "username": "alice"}); r.Code != 403 {
		t.Fatalf("bad token: %d", r.Code)
	}
	r := c.do("POST", "/api/v1/setup/begin", map[string]string{"token": tok, "username": "alice"})
	var b auth.SetupBeginResult
	r.json(&b)
	h.totps["alice"] = b.TOTP.Secret
	if r = c.do("POST", "/api/v1/setup/finish", map[string]any{"token": tok, "setup_id": b.SetupID, "password": "short", "totp": h.code("alice")}); r.Code != 400 {
		t.Fatalf("weak password: %d", r.Code)
	}
	if r = c.do("POST", "/api/v1/setup/finish", map[string]any{"token": tok, "setup_id": b.SetupID, "password": h.passwd}); r.Code != 400 {
		t.Fatalf("MFA is mandatory: %d", r.Code)
	}
	r = c.do("POST", "/api/v1/setup/finish", map[string]any{"token": tok, "setup_id": b.SetupID, "password": h.passwd, "totp": h.code("alice")})
	if r.Code != 200 {
		t.Fatalf("finish: %d %s", r.Code, r.Body)
	}
	me := c.adopt(r)
	if !contains(toStrings(me["roles"]), core.RoleAdmin) {
		t.Fatalf("first user must be admin: %v", me)
	}
	if r = c.do("GET", "/api/v1/users", nil); r.Code != 200 {
		t.Fatalf("admin session: %d", r.Code)
	}
	if r = h.client().do("POST", "/api/v1/setup/begin", map[string]string{"token": tok, "username": "mallory"}); r.Code != 403 {
		t.Fatalf("setup token must be single use: %d", r.Code)
	}
}

func toStrings(v any) []string {
	var out []string
	if l, ok := v.([]any); ok {
		for _, x := range l {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
	}
	return out
}

func TestSecurityHeadersAndClientIP(t *testing.T) {
	h := newHarness(t)
	r := h.client().do("GET", "/api/v1/system", nil)
	for k, want := range map[string]string{"X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer"} {
		if r.Header().Get(k) != want {
			t.Errorf("%s = %q", k, r.Header().Get(k))
		}
	}
	csp := r.Header().Get("Content-Security-Policy")
	if strings.Contains(csp, "unsafe-inline") || !strings.Contains(csp, "frame-ancestors 'none'") {
		t.Errorf("csp %q", csp)
	}
	if !strings.Contains(r.Header().Get("Strict-Transport-Security"), "max-age") {
		t.Error("HSTS missing")
	}
	trusted := h.cfg.TrustedProxyPrefixes()
	mk := func(remote, xff string) string {
		req, _ := http.NewRequest("GET", "/", nil)
		req.RemoteAddr = remote
		if xff != "" {
			req.Header.Set("X-Forwarded-For", xff)
		}
		return clientIP(req, trusted).String()
	}
	if got := mk("198.51.100.7:1", "203.0.113.9"); got != "198.51.100.7" {
		t.Errorf("untrusted peer must not be able to spoof: %s", got)
	}
	if got := mk("192.0.2.10:1", "198.51.100.1, 203.0.113.9"); got != "203.0.113.9" {
		t.Errorf("trusted proxy: %s", got)
	}
	// SPA fallback and API 404
	if r := h.client().do("GET", "/targets", nil); r.Code != 200 || !strings.Contains(r.Header().Get("Content-Type"), "text/html") {
		t.Errorf("spa: %d", r.Code)
	}
	if r := h.client().do("GET", "/api/v1/nope", nil); r.Code != 404 || r.errCode() != CodeNotFound {
		t.Errorf("api 404: %d %s", r.Code, r.Body)
	}
}

func TestSafeReturnTo(t *testing.T) {
	for in, want := range map[string]string{
		"/targets":             "/targets",
		"/a/K7QM-2XRD?x=1":     "/a/K7QM-2XRD?x=1",
		"//evil.example.net":   "/",
		"https://evil.example": "/",
		"/\\evil.example.net":  "/",
		"javascript:alert(1)":  "/",
		"":                     "/",
	} {
		if got := auth.SafeReturnTo(in); got != want {
			t.Errorf("%q → %q, want %q", in, got, want)
		}
	}
}
