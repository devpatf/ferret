package api

// Regression tests for the security review (each ports a proof of concept and asserts that the
// attack now fails).

import (
	"context"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/devpatf/ferret/internal/auth"
	"github.com/devpatf/ferret/internal/auth/authtest"
	"github.com/devpatf/ferret/internal/core"
)

// H1: an OIDC user registers a passkey and tries to keep logging in with it after the IdP
// back-channel-logged them out. The passkey login must be rejected; inside a new SSO session the
// passkey still works for step-up approvals.
func TestSecOIDCPasskeyCannotBypassIdP(t *testing.T) {
	idp := authtest.NewIdP()
	defer idp.Server.Close()
	h := oidcHarness(t, idp)
	idp.SetClaims(map[string]any{"sub": "sub-alice", "preferred_username": "alice", "email": "alice@example.com",
		"groups": []any{"db-team", "ferret-auditors"}, "sid": "sid-1"})
	c := h.client()
	if _, err := ssoLogin(t, h, idp, c, ""); err != nil {
		t.Fatal(err)
	}
	c.adopt(c.do("GET", "/api/v1/me", nil))
	var opts auth.FlowOptions
	c.do("POST", "/api/v1/me/mfa/webauthn/begin", nil).json(&opts)
	dev := authtest.NewAuthenticator(origin)
	cred, err := dev.Register(authtest.MustJSON(opts.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	if r := c.do("POST", "/api/v1/me/mfa/webauthn/finish", map[string]any{"flow_id": opts.FlowID, "credential": cred}); r.Code != 200 {
		t.Fatalf("register: %d %s", r.Code, r.Body)
	}
	form := url.Values{"logout_token": {idp.LogoutToken("sub-alice", "")}}
	req := httptest.NewRequest("POST", origin+"/auth/oidc/corp/backchannel-logout", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	h.srv.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("backchannel: %d %s", rec.Code, rec.Body)
	}
	anon := h.client()
	anon.do("POST", "/api/v1/auth/passkey/begin", map[string]any{}).json(&opts)
	as, _ := dev.Assert(authtest.MustJSON(opts.PublicKey))
	if r := anon.do("POST", "/api/v1/auth/passkey/finish", map[string]any{"flow_id": opts.FlowID, "credential": as}); r.Code != 401 {
		t.Fatalf("SSO user logged in with a passkey, bypassing the IdP: %d %s", r.Code, r.Body)
	}
	if r := anon.do("GET", "/api/v1/audit/events", nil); r.Code != 401 {
		t.Fatalf("audit log reachable: %d", r.Code)
	}

	// the passkey remains usable for step-up inside a fresh SSO session
	c2 := h.client()
	if _, err := ssoLogin(t, h, idp, c2, ""); err != nil {
		t.Fatal(err)
	}
	c2.adopt(c2.do("GET", "/api/v1/me", nil))
	alice := mustUser(h, "alice")
	cf, err := h.srv.o.Approvals.Begin(context.Background(), core.LoginApprovalRequest{Purpose: core.ApprovalConfirm, UserID: alice.ID, SourceIP: "203.0.113.9", TargetName: "db01", Login: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	c2.do("POST", "/api/v1/auth/webauthn/begin", map[string]any{}).json(&opts)
	as, _ = dev.Assert(authtest.MustJSON(opts.PublicKey))
	if r := c2.do("POST", "/api/v1/approvals/"+cf.Code+"/approve", map[string]any{"webauthn": map[string]any{"flow_id": opts.FlowID, "credential": as}}); r.Code != 204 {
		t.Fatalf("step-up with the passkey of an SSO user: %d %s", r.Code, r.Body)
	}
}

// H1: a session of an SSO account that does not come from its IdP (e.g. created by a passkey login
// before the fix) is not accepted.
func TestSecSSOSessionWithoutProviderRejected(t *testing.T) {
	idp := authtest.NewIdP()
	defer idp.Server.Close()
	h := oidcHarness(t, idp)
	u := &core.User{Name: "bob", Source: "oidc:corp"}
	if err := h.st.CreateUser(context.Background(), u); err != nil {
		t.Fatal(err)
	}
	_, cookie, err := h.auth.CreateSession(context.Background(), auth.NewSessionParams{User: u, Method: core.AuthPasskey})
	if err != nil {
		t.Fatal(err)
	}
	c := h.client()
	c.cookie = cookie
	if r := c.do("GET", "/api/v1/me", nil); r.Code != 401 {
		t.Fatalf("SSO user session without provider accepted: %d", r.Code)
	}
}

// L7: an SSO login before the first-run setup must not provision a user (which would make the
// setup impossible forever).
func TestSecNoOIDCProvisioningBeforeSetup(t *testing.T) {
	idp := authtest.NewIdP()
	defer idp.Server.Close()
	h := oidcHarnessNoSetup(t, idp)
	if _, err := h.auth.InitSetup(context.Background()); err != nil {
		t.Fatal(err)
	}
	idp.SetClaims(map[string]any{"sub": "sub-mallory", "preferred_username": "mallory", "groups": []any{"db-team"}})
	c := h.client()
	if r := c.do("GET", "/auth/oidc/corp/start", nil); r.Code != 302 || !strings.HasPrefix(r.Header().Get("Location"), "/login?error=") {
		t.Fatalf("SSO start before setup: %d %s", r.Code, r.Header().Get("Location"))
	}
	// a flow started before (or crafted) is rejected at the callback as well
	_ = h.st.CreateUser(context.Background(), &core.User{Name: "tmp"})
	r := c.do("GET", "/auth/oidc/corp/start", nil)
	_ = h.st.DeleteUser(context.Background(), mustUser(h, "tmp").ID)
	cb, err := idp.Authorize(r.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if r = c.do("GET", strings.TrimPrefix(cb.String(), origin), nil); !strings.HasPrefix(r.Header().Get("Location"), "/login?error=") {
		t.Fatalf("SSO callback before setup accepted: %s", r.Header().Get("Location"))
	}
	if _, err := h.st.GetUserByName(context.Background(), "mallory"); err == nil {
		t.Fatal("SSO user provisioned before setup")
	}
	if !h.auth.SetupRequired(context.Background()) {
		t.Fatal("setup no longer possible")
	}
}

// L2: failed password attempts (even from the same address) do not block a passkey login, and
// do not lock the account for other addresses.
func TestSecPasskeyLoginIgnoresPasswordLockout(t *testing.T) {
	h := newHarness(t)
	h.user("bob")
	c := h.login("bob")
	var opts auth.FlowOptions
	c.do("POST", "/api/v1/me/mfa/webauthn/begin", nil).json(&opts)
	dev := authtest.NewAuthenticator(origin)
	cred, _ := dev.Register(authtest.MustJSON(opts.PublicKey))
	if r := c.do("POST", "/api/v1/me/mfa/webauthn/finish", map[string]any{"flow_id": opts.FlowID, "credential": cred}); r.Code != 200 {
		t.Fatalf("register: %d %s", r.Code, r.Body)
	}
	mallory := h.client()
	for i := 0; i < 8; i++ {
		mallory.do("POST", "/api/v1/auth/login", map[string]string{"username": "bob", "password": "wrong-password-123"})
	}
	if r := mallory.do("POST", "/api/v1/auth/login", map[string]string{"username": "bob", "password": h.passwd}); r.Code != 429 {
		t.Fatalf("the failing address must be locked: %d", r.Code)
	}
	other := h.client()
	other.ip = "198.51.100.20:1234"
	if r := other.do("POST", "/api/v1/auth/login", map[string]string{"username": "bob", "password": h.passwd}); r.Code != 200 {
		t.Fatalf("account locked for every address: %d %s", r.Code, r.Body)
	}
	h.clock.Advance(30 * time.Second) // per-address request rate limit (not the lockout)
	anon := h.client()                // same address as the failures
	anon.do("POST", "/api/v1/auth/passkey/begin", map[string]any{}).json(&opts)
	as, _ := dev.Assert(authtest.MustJSON(opts.PublicKey))
	if r := anon.do("POST", "/api/v1/auth/passkey/finish", map[string]any{"flow_id": opts.FlowID, "credential": as}); r.Code != 200 {
		t.Fatalf("passkey login blocked by password lockout: %d %s", r.Code, r.Body)
	}
}
