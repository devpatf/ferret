package api

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/devpatf/ferret/internal/audit"
	"github.com/devpatf/ferret/internal/auth"
	"github.com/devpatf/ferret/internal/auth/authtest"
	"github.com/devpatf/ferret/internal/config"
	"github.com/devpatf/ferret/internal/core"
	"github.com/devpatf/ferret/internal/store"
)

// ---------- dual control ----------

func TestDualControl(t *testing.T) {
	h := newHarness(t)
	h.user("alice", core.RoleAdmin)
	h.user("dave", core.RoleAdmin)
	h.user("carol", core.RoleAuditor)
	alice, dave, carol := h.login("alice"), h.login("dave"), h.login("carol")

	// turning dual control on is not gated
	if r := alice.do("PATCH", "/api/v1/settings", map[string]any{KeyDualControl: true}); r.Code != 200 {
		t.Fatalf("enable dual control: %d %s", r.Code, r.Body)
	}
	// admins on recordings is gated
	r := alice.do("PATCH", "/api/v1/settings", map[string]any{KeyAdminsRecordings: true, KeyRequireSameIP: true, "_reason": "incident review"})
	if r.Code != 202 {
		t.Fatalf("expected 202: %d %s", r.Code, r.Body)
	}
	var pr struct {
		Proposal store.Proposal `json:"proposal"`
	}
	r.json(&pr)
	if pr.Proposal.Key != KeyAdminsRecordings || pr.Proposal.Status != store.ProposalPending {
		t.Fatalf("%+v", pr.Proposal)
	}
	var settings map[string]any
	alice.do("GET", "/api/v1/settings", nil).json(&settings)
	if settings[KeyAdminsRecordings] != false || settings[KeyRequireSameIP] != true {
		t.Fatalf("gated key must wait, ungated applies: %v", settings)
	}
	if r = alice.do("GET", "/api/v1/sessions/s_1/recording", nil); r.Code != 403 {
		t.Fatalf("admin recordings before approval: %d", r.Code)
	}
	if r = alice.do("POST", "/api/v1/dual-control/"+pr.Proposal.ID+"/approve", map[string]any{}); r.Code != 403 {
		t.Fatalf("proposer must not approve: %d", r.Code)
	}
	if r = carol.do("POST", "/api/v1/dual-control/"+pr.Proposal.ID+"/approve", map[string]any{"comment": "ok"}); r.Code != 200 {
		t.Fatalf("auditor approve: %d %s", r.Code, r.Body)
	}
	if r = dave.do("POST", "/api/v1/dual-control/"+pr.Proposal.ID+"/approve", map[string]any{}); r.Code != 409 {
		t.Fatalf("double decision: %d", r.Code)
	}
	alice.do("GET", "/api/v1/settings", nil).json(&settings)
	if settings[KeyAdminsRecordings] != true {
		t.Fatal("approved change not applied")
	}
	// admins may now view recordings, which is audited
	_ = h.st.CreateSession(context.Background(), &core.Session{ID: "s_1", UserID: "u_x", UserName: "bob", TargetName: "db01", Login: "root", ClientIP: "203.0.113.9", Via: core.ViaDirect, RecordingID: "rec_1"})
	if r = alice.do("GET", "/api/v1/sessions/s_1/recording", nil); r.Code != 200 || r.Header().Get("Content-Type") != "application/x-asciicast" {
		t.Fatalf("admin recording after approval: %d %s", r.Code, r.Body)
	}
	if h.aud.count(audit.TRecViewed) != 1 {
		t.Fatal("recording.viewed missing")
	}

	// shortening retention needs approval; rejection keeps the value
	r = alice.do("PATCH", "/api/v1/settings", map[string]any{KeyRetentionAudit: 30})
	r.json(&pr)
	if r.Code != 202 {
		t.Fatalf("retention: %d", r.Code)
	}
	if r = dave.do("POST", "/api/v1/dual-control/"+pr.Proposal.ID+"/reject", map[string]any{"comment": "no"}); r.Code != 200 {
		t.Fatalf("reject: %d", r.Code)
	}
	alice.do("GET", "/api/v1/settings", nil).json(&settings)
	if settings[KeyRetentionAudit] != float64(365) {
		t.Fatalf("rejected change applied: %v", settings[KeyRetentionAudit])
	}
	// lengthening is not gated
	if r = alice.do("PATCH", "/api/v1/settings", map[string]any{KeyRetentionAudit: 400}); r.Code != 200 {
		t.Fatalf("lengthen: %d", r.Code)
	}

	// sinks: adding is direct, removing a required sink is gated
	if r = alice.do("PUT", "/api/v1/audit/sinks", []SinkConfig{{ID: "s1", Kind: "file", Name: "jsonl", Required: true, Enabled: true, Options: map[string]any{"path": "/var/log/ferret.jsonl"}}}); r.Code != 200 {
		t.Fatalf("add sink: %d %s", r.Code, r.Body)
	}
	if len(h.aud.sinks) != 1 {
		t.Fatal("ConfigureSinks not called")
	}
	_ = h.st.SetSetting(context.Background(), KeySinks, h.aud.sinks) // the audit stream persists its config
	if r = alice.do("PUT", "/api/v1/audit/sinks", []SinkConfig{}); r.Code != 202 {
		t.Fatalf("remove sink must be gated: %d %s", r.Code, r.Body)
	}
	// turning dual control off is gated as well
	if r = alice.do("PATCH", "/api/v1/settings", map[string]any{KeyDualControl: false}); r.Code != 202 {
		t.Fatalf("disable dual control: %d", r.Code)
	}
	if n := h.aud.count(audit.TDualControl); n < 6 {
		t.Fatalf("dualcontrol events: %d (%v)", n, h.aud.Types())
	}
	if !contains(h.notes.events(), audit.TDualControl) || !contains(h.notes.events(), audit.TConfigChanged) {
		t.Fatalf("auditors must be notified: %v", h.notes.events())
	}
	for _, e := range h.aud.Events {
		b, _ := json.Marshal(e)
		if strings.Contains(string(b), "/var/log/ferret.jsonl") && e.Type != audit.TConfigChanged && e.Type != audit.TDualControl {
			t.Fatalf("unexpected leak in %s", e.Type)
		}
	}
}

func TestSettingsSecretsRedacted(t *testing.T) {
	h := newHarness(t)
	h.user("alice", core.RoleAdmin)
	c := h.login("alice")
	r := c.do("PATCH", "/api/v1/settings", map[string]any{"notify.webhooks": []map[string]any{{"url": "https://hooks.example.com/ferret", "secret": "s3cr3t-value", "events": []string{"request.*"}}},
		"notify.ntfy": map[string]any{"url": "https://ntfy.example.com", "topic": "ferret", "token": "tk-secret"}})
	if r.Code != 200 {
		t.Fatalf("%d %s", r.Code, r.Body)
	}
	if strings.Contains(r.Body.String(), "s3cr3t-value") || strings.Contains(r.Body.String(), "tk-secret") || !strings.Contains(r.Body.String(), `"secret_set":true`) {
		t.Fatalf("secrets leaked or missing marker: %s", r.Body)
	}
	for _, e := range h.aud.Events {
		b, _ := json.Marshal(e)
		if strings.Contains(string(b), "s3cr3t-value") || strings.Contains(string(b), "tk-secret") {
			t.Fatalf("secret in audit event %s", b)
		}
	}
	// unknown keys are rejected
	if r = c.do("PATCH", "/api/v1/settings", map[string]any{"security.nope": true}); r.Code != 400 {
		t.Fatalf("unknown key: %d", r.Code)
	}
}

// ---------- browser approvals ----------

func TestApprovals(t *testing.T) {
	h := newHarness(t)
	bob := h.user("bob")
	h.user("carol")
	bc, cc := h.login("bob"), h.login("carol")
	ap := h.srv.o.Approvals
	ctx := context.Background()

	// login purpose: any logged-in user confirms and becomes the SSH identity
	la, err := ap.Begin(ctx, core.LoginApprovalRequest{Purpose: core.ApprovalLogin, SourceIP: "203.0.113.9", ClientVersion: "SSH-2.0-OpenSSH_10.2", TargetName: "db01", Login: "root", Via: core.ViaDirect})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(la.URL, origin+"/a/") || len(la.Code) != 9 {
		t.Fatalf("%+v", la)
	}
	var view auth.ApprovalView
	r := bc.do("GET", "/api/v1/approvals/"+strings.ToLower(strings.ReplaceAll(la.Code, "-", "")), nil)
	r.json(&view)
	if r.Code != 200 || view.SourceIP != "203.0.113.9" || !view.SameIP || view.Target != "db01" {
		t.Fatalf("view: %d %+v", r.Code, view)
	}
	// a password-only session is not enough to approve a login (M2)
	if r = bc.do("POST", "/api/v1/approvals/"+la.Code+"/approve", nil); r.Code != 403 || r.errCode() != CodeReauth {
		t.Fatalf("approve with a password-only session: %d %s", r.Code, r.Body)
	}
	h.enrollTOTP(bc, "bob")
	done := make(chan *core.Identity, 1)
	go func() { id, _ := ap.Wait(ctx, la.ID); done <- id }()
	if r = bc.do("POST", "/api/v1/approvals/"+la.Code+"/approve", nil); r.Code != 204 {
		t.Fatalf("approve: %d %s", r.Code, r.Body)
	}
	id := <-done
	if id == nil || id.UserID != bob.ID || id.Method != core.AuthBrowser || id.SourceIP.String() != "203.0.113.9" {
		t.Fatalf("identity: %+v", id)
	}
	if r = cc.do("POST", "/api/v1/approvals/"+la.Code+"/approve", nil); r.Code != 409 {
		t.Fatalf("second approve: %d", r.Code)
	}

	// confirm purpose is bound to the user and needs a fresh SSO/passkey proof
	cf, _ := ap.Begin(ctx, core.LoginApprovalRequest{Purpose: core.ApprovalConfirm, UserID: bob.ID, SourceIP: "203.0.113.9", TargetName: "db01", Login: "root"})
	if r = cc.do("GET", "/api/v1/approvals/"+cf.Code, nil); r.Code != 404 {
		t.Fatalf("other user sees bound approval: %d", r.Code)
	}
	if r = cc.do("POST", "/api/v1/approvals/"+cf.Code+"/approve", nil); r.Code != 404 {
		t.Fatalf("other user approves bound approval: %d", r.Code)
	}
	if r = bc.do("POST", "/api/v1/approvals/"+cf.Code+"/approve", nil); r.Code != 403 || r.errCode() != CodeReauth {
		t.Fatalf("confirm without fresh proof: %d %s", r.Code, r.Body)
	}

	// "this wasn't me"
	errc := make(chan error, 1)
	go func() { _, err := ap.Wait(ctx, cf.ID); errc <- err }()
	if r = bc.do("POST", "/api/v1/approvals/"+cf.Code+"/deny", nil); r.Code != 204 {
		t.Fatalf("deny: %d", r.Code)
	}
	if err := <-errc; !errors.Is(err, auth.ErrApprovalDenied) {
		t.Fatalf("wait after deny: %v", err)
	}
	if !contains(h.notes.events(), audit.TLoginApproval) {
		t.Fatal("deny must alert")
	}

	// require_same_ip
	_ = h.st.SetSetting(ctx, KeyRequireSameIP, true)
	other, _ := ap.Begin(ctx, core.LoginApprovalRequest{Purpose: core.ApprovalLogin, SourceIP: "198.51.100.7", TargetName: "db01", Login: "root"})
	if r = bc.do("POST", "/api/v1/approvals/"+other.Code+"/approve", nil); r.Code != 403 {
		t.Fatalf("ip mismatch: %d", r.Code)
	}
	ap.Cancel(other.ID)

	// expiry
	old := config.BrowserApprovalTTL
	config.BrowserApprovalTTL = 50 * time.Millisecond
	defer func() { config.BrowserApprovalTTL = old }()
	ex, _ := ap.Begin(ctx, core.LoginApprovalRequest{Purpose: core.ApprovalLogin, SourceIP: "203.0.113.9", TargetName: "db01", Login: "root"})
	if _, err := ap.Wait(ctx, ex.ID); !errors.Is(err, auth.ErrApprovalExpired) {
		t.Fatalf("expected expiry: %v", err)
	}
	if r = bc.do("POST", "/api/v1/approvals/"+ex.Code+"/approve", nil); r.Code != 409 {
		t.Fatalf("approve expired: %d", r.Code)
	}
}

// ---------- passkeys ----------

func TestPasskeyRegistrationLoginAndConfirm(t *testing.T) {
	h := newHarness(t)
	bob := h.user("bob")
	c := h.login("bob")
	var opts auth.FlowOptions
	r := c.do("POST", "/api/v1/me/mfa/webauthn/begin", nil)
	r.json(&opts)
	dev := authtest.NewAuthenticator(origin)
	cred, err := dev.Register(authtest.MustJSON(opts.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	if r = c.do("POST", "/api/v1/me/mfa/webauthn/finish", map[string]any{"flow_id": opts.FlowID, "name": "laptop", "credential": cred}); r.Code != 200 {
		t.Fatalf("register: %d %s", r.Code, r.Body)
	}
	var me map[string]any
	c.do("GET", "/api/v1/me", nil).json(&me)
	if me["mfa"].(map[string]any)["passkeys"] != float64(1) {
		t.Fatalf("me: %v", me)
	}

	// usernameless login
	anon := h.client()
	anon.do("POST", "/api/v1/auth/passkey/begin", map[string]any{}).json(&opts)
	as, err := dev.Assert(authtest.MustJSON(opts.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	r = anon.do("POST", "/api/v1/auth/passkey/finish", map[string]any{"flow_id": opts.FlowID, "credential": as})
	if r.Code != 200 {
		t.Fatalf("passkey login: %d %s", r.Code, r.Body)
	}
	m := anon.adopt(r)
	if m["method"] != core.AuthPasskey || m["user"].(map[string]any)["id"] != bob.ID {
		t.Fatalf("me: %v", m)
	}
	// replaying the same assertion fails (flow consumed)
	if r = h.client().do("POST", "/api/v1/auth/passkey/finish", map[string]any{"flow_id": opts.FlowID, "credential": as}); r.Code != 401 {
		t.Fatalf("replay: %d", r.Code)
	}

	// step-up confirm with a fresh assertion
	ap := h.srv.o.Approvals
	cf, _ := ap.Begin(context.Background(), core.LoginApprovalRequest{Purpose: core.ApprovalConfirm, UserID: bob.ID, SourceIP: "203.0.113.9", TargetName: "db01", Login: "root"})
	anon.do("POST", "/api/v1/auth/webauthn/begin", map[string]any{}).json(&opts)
	as, _ = dev.Assert(authtest.MustJSON(opts.PublicKey))
	if r = anon.do("POST", "/api/v1/approvals/"+cf.Code+"/approve", map[string]any{"webauthn": map[string]any{"flow_id": opts.FlowID, "credential": as}}); r.Code != 204 {
		t.Fatalf("confirm: %d %s", r.Code, r.Body)
	}
	id, err := ap.Wait(context.Background(), cf.ID)
	if err != nil || !id.MFA() {
		t.Fatalf("confirmed identity: %+v %v", id, err)
	}
}

// ---------- OIDC ----------

func oidcHarness(t *testing.T, idp *authtest.IdP) *harness {
	h := oidcHarnessNoSetup(t, idp)
	h.user("admin0", core.RoleAdmin) // first-run setup done (SSO logins are rejected before)
	return h
}

func oidcHarnessNoSetup(t *testing.T, idp *authtest.IdP) *harness {
	return newHarness(t, func(c *config.Config) {
		c.OIDC = []config.OIDCProvider{{ID: "corp", Name: "Corp SSO", Issuer: idp.Issuer(), ClientID: idp.ClientID, ClientSecret: idp.ClientSecret,
			Scopes: []string{"openid", "profile", "email", "groups"}, GroupsClaim: "groups", UsernameClaim: "preferred_username",
			RoleMap: map[string]string{"ferret-auditors": core.RoleAuditor}, AllowedGroups: []string{"db-team", "ferret-auditors"}}}
	})
}

// ssoLogin runs start → IdP → callback and returns the client and the final redirect.
func ssoLogin(t *testing.T, h *harness, idp *authtest.IdP, c *client, query string) (string, error) {
	t.Helper()
	r := c.do("GET", "/auth/oidc/corp/start"+query, nil)
	if r.Code != 302 {
		t.Fatalf("start: %d %s", r.Code, r.Body)
	}
	cb, err := idp.Authorize(r.Header().Get("Location"))
	if err != nil {
		return "", err
	}
	if !strings.HasPrefix(cb.String(), origin+"/auth/oidc/corp/callback") {
		t.Fatalf("redirect_uri %s", cb)
	}
	r = c.do("GET", strings.TrimPrefix(cb.String(), origin), nil)
	if r.Code != 302 {
		t.Fatalf("callback: %d %s", r.Code, r.Body)
	}
	return r.Header().Get("Location"), nil
}

func TestOIDCLoginMappingAndLogout(t *testing.T) {
	idp := authtest.NewIdP()
	defer idp.Server.Close()
	h := oidcHarness(t, idp)
	idp.SetClaims(map[string]any{"sub": "sub-alice", "preferred_username": "alice", "email": "alice@example.com", "name": "Alice Example",
		"groups": []any{"db-team", "ferret-auditors"}, "sid": "sid-1", "amr": []any{"pwd", "mfa"}})
	c := h.client()
	loc, err := ssoLogin(t, h, idp, c, "?return_to=/targets")
	if err != nil || loc != "/targets" {
		t.Fatalf("login: %q %v", loc, err)
	}
	if idp.LastAuthorize.Get("code_challenge_method") != "S256" || idp.LastAuthorize.Get("nonce") == "" {
		t.Fatal("PKCE/nonce missing")
	}
	var me map[string]any
	r := c.do("GET", "/api/v1/me", nil)
	r.json(&me)
	if r.Code != 200 || me["method"] != core.AuthOIDC || !contains(toStrings(me["groups"]), "corp:db-team") || !contains(toStrings(me["roles"]), core.RoleAuditor) {
		t.Fatalf("me: %d %v", r.Code, me)
	}
	u := mustUser(h, "alice")
	if u.Source != "oidc:corp" || u.LastSSOAt == nil || u.DisplayName != "Alice Example" {
		t.Fatalf("provisioned user: %+v", u)
	}

	// next login without the auditors group removes the IdP-granted role
	idp.SetClaims(map[string]any{"sub": "sub-alice", "preferred_username": "alice", "groups": []any{"db-team"}, "sid": "sid-2"})
	c2 := h.client()
	if _, err := ssoLogin(t, h, idp, c2, ""); err != nil {
		t.Fatal(err)
	}
	if roles, _ := h.st.UserRoles(context.Background(), u.ID); contains(roles, core.RoleAuditor) {
		t.Fatalf("role not revoked: %v", roles)
	}

	// back-channel logout by sid kills only that session
	form := url.Values{"logout_token": {idp.LogoutToken("", "sid-1")}}
	req := httptest.NewRequest("POST", origin+"/auth/oidc/corp/backchannel-logout", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	h.srv.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("backchannel: %d %s", rec.Code, rec.Body)
	}
	if r = c.do("GET", "/api/v1/me", nil); r.Code != 401 {
		t.Fatalf("session sid-1 still valid: %d", r.Code)
	}
	if r = c2.do("GET", "/api/v1/me", nil); r.Code != 200 {
		t.Fatalf("session sid-2 must survive: %d", r.Code)
	}
	// invalid logout token (signed by someone else / an ID token with nonce) is rejected
	bad := httptest.NewRequest("POST", origin+"/auth/oidc/corp/backchannel-logout", strings.NewReader(url.Values{"logout_token": {"e30.e30.e30"}}.Encode()))
	bad.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	h.srv.ServeHTTP(rec, bad)
	if rec.Code != 400 {
		t.Fatalf("bad logout token: %d", rec.Code)
	}

	// refresh revalidation: the IdP rejects the refresh token → session ends
	idp.RejectRefresh = true
	h.clock.Advance(auth.RefreshInterval + time.Minute)
	if err := h.auth.OIDC.RevalidateOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if r = c2.do("GET", "/api/v1/me", nil); r.Code != 401 {
		t.Fatalf("revoked at IdP but session alive: %d", r.Code)
	}
}

func TestOIDCRejections(t *testing.T) {
	idp := authtest.NewIdP()
	defer idp.Server.Close()
	h := oidcHarness(t, idp)

	// allowed_groups
	idp.SetClaims(map[string]any{"sub": "sub-mallory", "preferred_username": "mallory", "groups": []any{"contractors"}})
	loc, _ := ssoLogin(t, h, idp, h.client(), "")
	if !strings.HasPrefix(loc, "/login?error=") {
		t.Fatalf("not-allowed user logged in: %s", loc)
	}
	if _, err := h.st.GetUserByName(context.Background(), "mallory"); err == nil {
		t.Fatal("not-allowed user was provisioned")
	}

	// nonce mismatch
	idp.SetClaims(map[string]any{"sub": "sub-bob", "preferred_username": "bob", "groups": []any{"db-team"}})
	idp.NonceOverride = "other-nonce"
	if loc, _ = ssoLogin(t, h, idp, h.client(), ""); !strings.HasPrefix(loc, "/login?error=") {
		t.Fatalf("nonce mismatch accepted: %s", loc)
	}
	idp.NonceOverride = ""

	// missing browser binding cookie (login CSRF) and state replay
	c := h.client()
	r := c.do("GET", "/auth/oidc/corp/start", nil)
	cb, _ := idp.Authorize(r.Header().Get("Location"))
	thief := h.client()
	if r = thief.do("GET", strings.TrimPrefix(cb.String(), origin), nil); !strings.HasPrefix(r.Header().Get("Location"), "/login?error=") {
		t.Fatalf("callback without binding cookie accepted: %s", r.Header().Get("Location"))
	}
	if r = c.do("GET", strings.TrimPrefix(cb.String(), origin), nil); !strings.HasPrefix(r.Header().Get("Location"), "/login?error=") {
		t.Fatal("state must be single use")
	}

	// a local account with the same name is never taken over
	h.user("carol")
	idp.SetClaims(map[string]any{"sub": "sub-carol", "preferred_username": "carol", "groups": []any{"db-team"}})
	if loc, _ = ssoLogin(t, h, idp, h.client(), ""); !strings.HasPrefix(loc, "/login?error=") {
		t.Fatalf("account takeover: %s", loc)
	}

	// open redirect via return_to
	idp.SetClaims(map[string]any{"sub": "sub-bob", "preferred_username": "bob", "groups": []any{"db-team"}})
	if loc, _ = ssoLogin(t, h, idp, h.client(), "?return_to="+url.QueryEscape("//evil.example.net/x")); loc != "/" {
		t.Fatalf("open redirect: %s", loc)
	}
}

func TestOIDCReauth(t *testing.T) {
	idp := authtest.NewIdP()
	defer idp.Server.Close()
	h := oidcHarness(t, idp)
	idp.SetClaims(map[string]any{"sub": "sub-bob", "preferred_username": "bob", "groups": []any{"db-team"}})
	c := h.client()
	if _, err := ssoLogin(t, h, idp, c, ""); err != nil {
		t.Fatal(err)
	}
	old := c.cookie
	if _, err := ssoLogin(t, h, idp, c, "?reauth=1&return_to=/profile"); err != nil {
		t.Fatal(err)
	}
	if idp.LastAuthorize.Get("prompt") != "login" || idp.LastAuthorize.Get("max_age") != "0" {
		t.Fatalf("reauth must force a login: %v", idp.LastAuthorize)
	}
	if c.cookie == old {
		t.Fatal("re-auth must rotate the session")
	}
	if r := (&client{h: h, cookie: old, ip: c.ip}).do("GET", "/api/v1/me", nil); r.Code != 401 {
		t.Fatalf("old session alive after reauth: %d", r.Code)
	}
	// stale auth_time from the IdP is not accepted as re-auth
	idp.AuthTime = time.Now().Add(-time.Hour)
	if loc, _ := ssoLogin(t, h, idp, c, "?reauth=1"); !strings.Contains(loc, "reauth_not_fresh") {
		t.Fatalf("stale reauth accepted: %s", loc)
	}
}

// ---------- CLI login ----------

func TestCLILoginExchange(t *testing.T) {
	h := newHarness(t)
	h.user("bob")
	q := "/cli/login?port=45000&state=abcdefghijklmnop&code_challenge=" + PKCEChallenge(strings.Repeat("v", 43)) + "&code_challenge_method=S256"
	if r := h.client().do("GET", q, nil); r.Code != 302 || !strings.HasPrefix(r.Header().Get("Location"), "/login?return_to=") {
		t.Fatalf("unauthenticated consent page: %d %s", r.Code, r.Header().Get("Location"))
	}
	c := h.login("bob")
	if r := c.do("GET", q, nil); r.Code != 200 {
		t.Fatalf("consent page: %d", r.Code)
	}
	verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	authorize := func() string {
		r := c.do("POST", "/api/v1/cli/authorize", map[string]any{"port": 45000, "state": "abcdefghijklmnop", "code_challenge": PKCEChallenge(verifier), "code_challenge_method": "S256"})
		if r.Code != 200 {
			t.Fatalf("authorize: %d %s", r.Code, r.Body)
		}
		var m map[string]string
		r.json(&m)
		u, _ := url.Parse(m["redirect_url"])
		if u.Host != "127.0.0.1:45000" || u.Query().Get("state") != "abcdefghijklmnop" {
			t.Fatalf("redirect %s", u)
		}
		return u.Query().Get("code")
	}
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	sp, _ := ssh.NewPublicKey(pub)
	pk := string(ssh.MarshalAuthorizedKey(sp))

	code := authorize()
	cli := h.client()
	if r := cli.do("POST", "/api/v1/cli/exchange", map[string]any{"code": code, "code_verifier": strings.Repeat("x", 43), "public_key": pk}); r.Code != 400 {
		t.Fatalf("wrong verifier: %d", r.Code)
	}
	if r := cli.do("POST", "/api/v1/cli/exchange", map[string]any{"code": code, "code_verifier": verifier, "public_key": pk}); r.Code != 400 {
		t.Fatalf("code must be single use: %d", r.Code)
	}
	code = authorize()
	r := cli.do("POST", "/api/v1/cli/exchange", map[string]any{"code": code, "code_verifier": verifier, "public_key": pk})
	if r.Code != 200 {
		t.Fatalf("exchange: %d %s", r.Code, r.Body)
	}
	var ex certResponse
	r.json(&ex)
	certKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(ex.Certificate))
	if err != nil {
		t.Fatal(err)
	}
	if cert, ok := certKey.(*ssh.Certificate); !ok || cert.ValidPrincipals[0] != "bob" {
		t.Fatalf("certificate: %v", certKey)
	}
	if !strings.HasPrefix(ex.Token, TokenPrefix) || ex.SSHHost == "" || ex.User == nil || ex.User.Name != "bob" || !strings.HasPrefix(ex.KnownHostsLine, "@cert-authority *.ferret ") {
		t.Fatalf("exchange response: %+v", ex)
	}
	if h.aud.count(audit.TCertIssued) != 1 || h.aud.count(audit.TTokenChanged) != 1 {
		t.Fatalf("events %v", h.aud.Types())
	}
	tc := &client{h: h, bearer: ex.Token, ip: "203.0.113.9:1"}
	if r = tc.do("POST", "/api/v1/certs/user", map[string]any{"public_key": pk}); r.Code != 200 {
		t.Fatalf("renew: %d %s", r.Code, r.Body)
	}
	if r = tc.do("GET", "/api/v1/my/targets", nil); r.Code != 200 {
		t.Fatalf("cli token on portal: %d", r.Code)
	}
	if r = tc.do("GET", "/api/v1/users", nil); r.Code != 403 {
		t.Fatalf("cli token for a non-admin: %d", r.Code)
	}
	// disabling the user kills the token
	admin := h.user("alice", core.RoleAdmin)
	_ = admin
	ac := h.login("alice")
	if r = ac.do("POST", "/api/v1/users/bob/disable", nil); r.Code != 200 {
		t.Fatalf("disable: %d %s", r.Code, r.Body)
	}
	if r = tc.do("GET", "/api/v1/my/targets", nil); r.Code != 401 {
		t.Fatalf("token of disabled user: %d", r.Code)
	}
	if !contains(h.ca.revoked, mustUser(h, "bob").ID) {
		t.Fatal("certificates not revoked")
	}
}

// ---------- targets, pinning, file-managed objects, tickets ----------

func TestTargetsPinAndManagedBy(t *testing.T) {
	h := newHarness(t)
	h.user("alice", core.RoleAdmin)
	c := h.login("alice")
	if r := c.do("POST", "/api/v1/targets", map[string]any{"name": "db01", "address": "192.0.2.10", "auth": "password"}); r.Code != 400 {
		t.Fatalf("password auth without secret: %d", r.Code)
	}
	r := c.do("POST", "/api/v1/targets", map[string]any{"name": "db01", "address": "192.0.2.10", "auth": "password", "secret": "hunter2-example", "tags": map[string]string{"env": "prod"}})
	if r.Code != 201 || strings.Contains(r.Body.String(), "hunter2") || !strings.Contains(r.Body.String(), `"secret_set":true`) {
		t.Fatalf("create: %d %s", r.Code, r.Body)
	}
	var tv struct {
		ID string `json:"id"`
	}
	r.json(&tv)
	for _, e := range h.aud.Events {
		b, _ := json.Marshal(e)
		if strings.Contains(string(b), "hunter2") {
			t.Fatal("target secret in audit")
		}
	}
	if r = c.do("POST", "/api/v1/targets/"+tv.ID+"/pin", map[string]string{"fingerprint": "SHA256:abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG"}); r.Code != 400 {
		t.Fatalf("pin without test: %d", r.Code)
	}
	var tt TargetTest
	c.do("POST", "/api/v1/targets/"+tv.ID+"/test", nil).json(&tt)
	if r = c.do("POST", "/api/v1/targets/"+tv.ID+"/pin", map[string]string{"fingerprint": "SHA256:other-fingerprint-xxxxxxxxxxxxxxxx"}); r.Code != 400 {
		t.Fatalf("pin of other fingerprint: %d", r.Code)
	}
	if r = c.do("POST", "/api/v1/targets/"+tv.ID+"/pin", map[string]string{"fingerprint": tt.Fingerprint}); r.Code != 200 || h.aud.count(audit.THostKeyPinned) != 1 {
		t.Fatalf("pin: %d %s", r.Code, r.Body)
	}
	// updates keep the secret and tags unless given
	if r = c.do("PATCH", "/api/v1/targets/"+tv.ID, map[string]any{"description": "primary db"}); r.Code != 200 || !strings.Contains(r.Body.String(), `"env":"prod"`) || !strings.Contains(r.Body.String(), `"secret_set":true`) {
		t.Fatalf("patch: %d %s", r.Code, r.Body)
	}
	if r = c.do("POST", "/api/v1/targets", map[string]any{"name": "web01", "address": "192.0.2.11", "managed_by": "file"}); r.Code != 400 {
		t.Fatalf("cookie sessions cannot set managed_by=file: %d", r.Code)
	}

	// a token (ferret apply) creates a file-managed object; the UI cannot change it
	r = c.do("POST", "/api/v1/me/tokens", map[string]any{"name": "apply", "scopes": []string{"read", "targets:write"}})
	var tr struct {
		Secret string `json:"secret"`
	}
	r.json(&tr)
	tc := &client{h: h, bearer: tr.Secret, ip: "198.51.100.7:1"}
	r = tc.do("POST", "/api/v1/targets", map[string]any{"name": "cobalt", "address": "198.51.100.20", "managed_by": "file"})
	if r.Code != 201 {
		t.Fatalf("apply create: %d %s", r.Code, r.Body)
	}
	if r = c.do("PATCH", "/api/v1/targets/cobalt", map[string]any{"description": "x"}); r.Code != 409 {
		t.Fatalf("UI edit of file-managed target: %d", r.Code)
	}
	if r = c.do("DELETE", "/api/v1/targets/cobalt", nil); r.Code != 409 {
		t.Fatalf("UI delete of file-managed target: %d", r.Code)
	}
	if r = tc.do("PUT", "/api/v1/targets/cobalt", map[string]any{"name": "cobalt", "address": "198.51.100.21", "port": 22, "auth": "ferret-ca", "enabled": true, "managed_by": "file"}); r.Code != 200 {
		t.Fatalf("apply update: %d %s", r.Code, r.Body)
	}

	// tickets: secret only once
	r = c.do("POST", "/api/v1/tickets", map[string]any{"target": "db01", "login": "root", "label": "contractor carol", "valid_for": "4h", "uses": 1})
	if r.Code != 201 {
		t.Fatalf("ticket: %d %s", r.Code, r.Body)
	}
	var tk struct {
		Secret string `json:"secret"`
	}
	r.json(&tk)
	if r = c.do("GET", "/api/v1/tickets", nil); strings.Contains(r.Body.String(), tk.Secret) || strings.Contains(r.Body.String(), "secret_hash") {
		t.Fatalf("ticket list leaks secret: %s", r.Body)
	}
}

func TestUsersLastAdminAndRoles(t *testing.T) {
	h := newHarness(t)
	alice := h.user("alice", core.RoleAdmin)
	h.user("bob")
	c := h.login("alice")
	if r := c.do("PUT", "/api/v1/users/"+alice.ID+"/roles", map[string]any{"roles": []string{"user"}}); r.Code != 409 {
		t.Fatalf("removing the last admin: %d", r.Code)
	}
	if r := c.do("POST", "/api/v1/users/"+alice.ID+"/disable", nil); r.Code != 409 {
		t.Fatalf("self disable: %d", r.Code)
	}
	if r := c.do("PUT", "/api/v1/users/bob/roles", map[string]any{"roles": []string{"user", "auditor"}}); r.Code != 200 {
		t.Fatalf("grant auditor: %d %s", r.Code, r.Body)
	}
	if !contains(h.notes.events(), audit.TRoleChanged) {
		t.Fatal("privileged role change must notify auditors")
	}
	if r := c.do("PUT", "/api/v1/users/bob/roles", map[string]any{"roles": []string{"root"}}); r.Code != 400 {
		t.Fatalf("unknown role: %d", r.Code)
	}
	h.clock.Advance(config.ReauthWindow + time.Minute)
	if r := c.do("DELETE", "/api/v1/users/bob", nil); r.Code != 403 {
		t.Fatalf("delete without reauth: %d", r.Code)
	}
}

func TestEventsFilter(t *testing.T) {
	h := newHarness(t)
	h.user("bob")
	user := &core.Identity{UserID: "u_bob", UserName: "bob", Roles: []string{"user"}}
	aud := &core.Identity{UserID: "u_carol", UserName: "carol", Roles: []string{"auditor"}}
	req := httptest.NewRequest("GET", "/", nil)
	own := audit.Event{Type: audit.TSessionStarted, Actor: audit.Actor{ID: "u_bob"}}
	other := audit.Event{Type: audit.TSessionStarted, Actor: audit.Actor{ID: "u_dave"}}
	integ := audit.Event{Type: audit.TAuditVerify}
	if n := len(h.srv.sseEvents(req, user, own)); n != 1 {
		t.Fatalf("own session event: %d", n)
	}
	if n := len(h.srv.sseEvents(req, user, other)); n != 0 {
		t.Fatalf("foreign session event leaked: %d", n)
	}
	if n := len(h.srv.sseEvents(req, user, integ)); n != 0 {
		t.Fatal("integrity to user")
	}
	if ev := h.srv.sseEvents(req, aud, other); len(ev) != 2 || ev[1].name != "audit" {
		t.Fatalf("auditor events: %+v", ev)
	}
	_ = http.StatusOK
}
