package api

// Regression tests for the security review (each ports a proof of concept and asserts that the
// attack now fails).

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/devpatf/ferret/internal/auth"
	"github.com/devpatf/ferret/internal/auth/authtest"
	"github.com/devpatf/ferret/internal/config"
	"github.com/devpatf/ferret/internal/core"
	"github.com/devpatf/ferret/internal/store"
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

type proposalResp struct {
	Proposal store.Proposal `json:"proposal"`
}

// H2: one admin must not defeat dual control with a sock-puppet account, grant itself the
// auditor role or take over an auditor account by resetting its password.
func TestSecDualControlSockPuppet(t *testing.T) {
	h := newHarness(t)
	h.user("alice", core.RoleAdmin)
	h.user("carol", core.RoleAuditor)
	alice, carol := h.login("alice"), h.login("carol")
	if r := alice.do("PATCH", "/api/v1/settings", map[string]any{KeyDualControl: true}); r.Code != 200 {
		t.Fatalf("dual control: %d %s", r.Code, r.Body)
	}
	var pr proposalResp
	r := alice.do("PATCH", "/api/v1/settings", map[string]any{KeyRetentionAudit: 1})
	r.json(&pr)
	if r.Code != 202 {
		t.Fatalf("proposal: %d", r.Code)
	}
	retention := pr.Proposal.ID

	// sock puppet: creating it is allowed, promoting it needs a second person
	if r = alice.do("POST", "/api/v1/users", map[string]any{"name": "alice2", "password": h.passwd}); r.Code != 201 {
		t.Fatalf("create: %d %s", r.Code, r.Body)
	}
	r = alice.do("PUT", "/api/v1/users/alice2/roles", map[string]any{"roles": []string{"admin"}})
	if r.Code != 202 {
		t.Fatalf("granting admin must be a dual-control proposal: %d %s", r.Code, r.Body)
	}
	r.json(&pr)
	if roles, _ := h.st.UserRoles(context.Background(), mustUser(h, "alice2").ID); contains(roles, core.RoleAdmin) {
		t.Fatal("admin granted before approval")
	}
	if r = alice.do("POST", "/api/v1/dual-control/"+pr.Proposal.ID+"/approve", map[string]any{}); r.Code != 403 {
		t.Fatalf("proposer approved own promotion: %d", r.Code)
	}
	// even if a real second person approves the promotion, the puppet may not approve alice's changes
	if r = carol.do("POST", "/api/v1/dual-control/"+pr.Proposal.ID+"/approve", map[string]any{}); r.Code != 200 {
		t.Fatalf("auditor approves promotion: %d %s", r.Code, r.Body)
	}
	puppet := h.login("alice2")
	if r = puppet.do("POST", "/api/v1/dual-control/"+retention+"/approve", map[string]any{}); r.Code != 403 {
		t.Fatalf("puppet approved the proposal of its creator: %d %s", r.Code, r.Body)
	}
	// nor the other way round
	r = puppet.do("PATCH", "/api/v1/settings", map[string]any{KeyRetentionRec: 1})
	r.json(&pr)
	if r.Code != 202 {
		t.Fatalf("puppet proposal: %d %s", r.Code, r.Body)
	}
	if r = alice.do("POST", "/api/v1/dual-control/"+pr.Proposal.ID+"/approve", map[string]any{}); r.Code != 403 {
		t.Fatalf("creator approved the proposal of its puppet: %d %s", r.Code, r.Body)
	}
	var settings map[string]any
	alice.do("GET", "/api/v1/settings", nil).json(&settings)
	if settings[KeyRetentionAudit] != float64(365) || settings[KeyRetentionRec] != float64(90) {
		t.Fatalf("retention shortened by a single admin: %v", settings)
	}

	// self-granted auditor role: admin and auditor are mutually exclusive
	if r = alice.do("PUT", "/api/v1/users/alice/roles", map[string]any{"roles": []string{"admin", "auditor"}}); r.Code != 400 {
		t.Fatalf("admin+auditor accepted: %d %s", r.Code, r.Body)
	}
	if r = alice.do("GET", "/api/v1/audit/events", nil); r.Code != 403 {
		t.Fatalf("admin reads the audit log: %d", r.Code)
	}

	// password reset of an auditor: a proposal; the auditor may not approve their own reset
	r = alice.do("PATCH", "/api/v1/users/carol", map[string]any{"password": "attacker-chosen-pw"})
	if r.Code != 202 {
		t.Fatalf("staff password reset must be a proposal: %d %s", r.Code, r.Body)
	}
	r.json(&pr)
	if r = carol.do("POST", "/api/v1/dual-control/"+pr.Proposal.ID+"/approve", map[string]any{}); r.Code != 403 {
		t.Fatalf("subject approved the reset of its own password: %d", r.Code)
	}
	c := h.client()
	if r = c.do("POST", "/api/v1/auth/login", map[string]string{"username": "carol", "password": "attacker-chosen-pw"}); r.Code != 401 {
		t.Fatalf("reset password works before approval: %d", r.Code)
	}
}

// H2: with dual control off, staff role changes and staff password resets need a fresh re-auth
// (tokens never qualify), emit high-severity events and notify auditors; local auditors need MFA.
func TestSecStaffChangesWithoutDualControl(t *testing.T) {
	h := newHarness(t)
	h.user("alice", core.RoleAdmin)
	h.user("bob")
	carol := h.user("carol", core.RoleAuditor)
	alice := h.login("alice")
	h.clock.Advance(11 * time.Minute)
	if r := alice.do("PUT", "/api/v1/users/bob/roles", map[string]any{"roles": []string{"user", "auditor"}}); r.Code != 403 || r.errCode() != CodeReauth {
		t.Fatalf("staff grant without re-auth: %d %s", r.Code, r.Body)
	}
	if r := alice.do("PATCH", "/api/v1/users/carol", map[string]any{"password": "attacker-chosen-pw"}); r.Code != 403 || r.errCode() != CodeReauth {
		t.Fatalf("staff password reset without re-auth: %d %s", r.Code, r.Body)
	}
	// non-privileged changes still work without re-auth
	if r := alice.do("PATCH", "/api/v1/users/bob", map[string]any{"display_name": "Bob"}); r.Code != 200 {
		t.Fatalf("plain update: %d %s", r.Code, r.Body)
	}
	h.clock.Advance(31 * time.Second)
	if r := alice.do("POST", "/api/v1/auth/reauth", map[string]any{"password": h.passwd, "totp": h.code("alice")}); r.Code != 200 {
		t.Fatalf("reauth: %d %s", r.Code, r.Body)
	}
	before := len(h.notes.events())
	if r := alice.do("PUT", "/api/v1/users/bob/roles", map[string]any{"roles": []string{"user", "auditor"}}); r.Code != 200 {
		t.Fatalf("staff grant after re-auth: %d %s", r.Code, r.Body)
	}
	if r := alice.do("PATCH", "/api/v1/users/carol", map[string]any{"password": "attacker-chosen-pw"}); r.Code != 200 {
		t.Fatalf("staff password reset after re-auth: %d %s", r.Code, r.Body)
	}
	if n := len(h.notes.events()) - before; n < 2 {
		t.Fatalf("auditors must be notified of both changes: %v", h.notes.events())
	}
	high := 0
	for _, e := range h.aud.Events {
		if e.Severity == "high" && (e.Type == "role.changed" || (e.Type == "user.changed" && e.Subject != nil && e.Subject.ID == carol.ID)) {
			high++
		}
	}
	if high < 2 {
		t.Fatalf("high-severity events missing: %d", high)
	}
	// the auditor account is not usable with the password alone (MFA is mandatory for auditors)
	c := h.client()
	c.ip = "198.51.100.20:1"
	r := c.do("POST", "/api/v1/auth/login", map[string]string{"username": "carol", "password": "attacker-chosen-pw"})
	m := c.adopt(r)
	if r.Code != 200 || m["mfa_enrollment_required"] != true {
		t.Fatalf("auditor without MFA got a full session: %d %v", r.Code, m)
	}
	if r = c.do("GET", "/api/v1/audit/events", nil); r.Code != 403 || r.errCode() != CodeMFARequired {
		t.Fatalf("auditor reads audit log without MFA: %d %s", r.Code, r.Body)
	}
	// tokens never satisfy the re-auth
	var tok struct {
		Secret string `json:"secret"`
	}
	alice.do("POST", "/api/v1/me/tokens", map[string]any{"name": "ci", "scopes": []string{"users:write"}}).json(&tok)
	tc := &client{h: h, bearer: tok.Secret, ip: "203.0.113.9:1"}
	if r = tc.do("PUT", "/api/v1/users/bob/roles", map[string]any{"roles": []string{"user"}}); r.Code != 403 || r.errCode() != CodeReauth {
		t.Fatalf("token revoked a staff role: %d %s", r.Code, r.Body)
	}
}

// H2: group roles and memberships cannot be used to grant staff roles past the gate or to combine
// admin and auditor.
func TestSecStaffViaGroups(t *testing.T) {
	h := newHarness(t)
	h.user("alice", core.RoleAdmin)
	h.user("dave", core.RoleAdmin)
	bob := h.user("bob")
	alice := h.login("alice")
	var g GroupView
	alice.do("POST", "/api/v1/groups", map[string]any{"name": "auditors"}).json(&g)
	if r := alice.do("PUT", "/api/v1/groups/auditors/roles", map[string]any{"roles": []string{"auditor"}}); r.Code != 200 {
		t.Fatalf("group roles: %d %s", r.Code, r.Body)
	}
	dave := mustUser(h, "dave")
	if r := alice.do("PUT", "/api/v1/groups/auditors/members", map[string]any{"user_ids": []string{dave.ID}}); r.Code != 400 {
		t.Fatalf("admin joined an auditor group: %d %s", r.Code, r.Body)
	}
	if r := alice.do("PATCH", "/api/v1/settings", map[string]any{KeyDualControl: true}); r.Code != 200 {
		t.Fatal(r.Code)
	}
	r := alice.do("PUT", "/api/v1/groups/auditors/members", map[string]any{"user_ids": []string{bob.ID}})
	if r.Code != 202 {
		t.Fatalf("staff via membership must be a proposal: %d %s", r.Code, r.Body)
	}
	if roles, _ := h.st.UserRoles(context.Background(), bob.ID); contains(roles, core.RoleAuditor) {
		t.Fatal("auditor granted before approval")
	}
	var pr proposalResp
	r.json(&pr)
	dc := h.login("dave")
	if r = dc.do("POST", "/api/v1/dual-control/"+pr.Proposal.ID+"/approve", map[string]any{}); r.Code != 200 {
		t.Fatalf("approve: %d %s", r.Code, r.Body)
	}
	if roles, _ := h.st.UserRoles(context.Background(), bob.ID); !contains(roles, core.RoleAuditor) {
		t.Fatal("approved membership not applied")
	}
	if _, granted, _ := h.st.UserProvenance(context.Background(), bob.ID); !contains(granted, mustUser(h, "alice").ID) || !contains(granted, dave.ID) {
		t.Fatalf("provenance not recorded: %v", granted)
	}
	// removing oversight by deleting the staff group or the auditor account is gated as well
	if r = alice.do("DELETE", "/api/v1/groups/auditors", nil); r.Code != 202 {
		t.Fatalf("deleting a staff group: %d %s", r.Code, r.Body)
	}
	if r = alice.do("DELETE", "/api/v1/users/bob", nil); r.Code != 202 {
		t.Fatalf("deleting an auditor: %d %s", r.Code, r.Body)
	}
	if roles, _ := h.st.UserRoles(context.Background(), bob.ID); !contains(roles, core.RoleAuditor) {
		t.Fatal("auditor removed before approval")
	}
}

// H2: an IdP role mapping that would yield admin and auditor grants neither.
func TestSecIdPRoleMapConflict(t *testing.T) {
	idp := authtest.NewIdP()
	defer idp.Server.Close()
	h := newHarness(t, func(c *config.Config) {
		c.OIDC = []config.OIDCProvider{{ID: "corp", Name: "Corp", Issuer: idp.Issuer(), ClientID: idp.ClientID, ClientSecret: idp.ClientSecret,
			Scopes: []string{"openid"}, GroupsClaim: "groups", UsernameClaim: "preferred_username",
			RoleMap: map[string]string{"ferret-admins": core.RoleAdmin, "ferret-auditors": core.RoleAuditor}}}
	})
	h.user("admin0", core.RoleAdmin)
	idp.SetClaims(map[string]any{"sub": "sub-erin", "preferred_username": "erin", "groups": []any{"ferret-admins", "ferret-auditors"}})
	c := h.client()
	if _, err := ssoLogin(t, h, idp, c, ""); err != nil {
		t.Fatal(err)
	}
	var me map[string]any
	c.do("GET", "/api/v1/me", nil).json(&me)
	roles := toStrings(me["roles"])
	if contains(roles, core.RoleAdmin) || contains(roles, core.RoleAuditor) {
		t.Fatalf("conflicting IdP roles granted: %v", roles)
	}
	found := false
	for _, e := range h.aud.Events {
		if e.Type == "role.changed" && e.Severity == "high" && e.Data["reason"] == "admin_auditor_conflict" {
			found = true
		}
	}
	if !found || !contains(h.notes.events(), "role.changed") {
		t.Fatal("conflict must be audited (high) and notified")
	}
}

// L5: a password reset ends the user's web sessions and API tokens; disabling ends everything.
func TestSecPasswordResetEndsSessionsAndTokens(t *testing.T) {
	h := newHarness(t)
	h.user("alice", core.RoleAdmin)
	h.user("bob")
	alice, bob := h.login("alice"), h.login("bob")
	h.clock.Advance(31 * time.Second)
	if r := bob.do("POST", "/api/v1/auth/reauth", map[string]any{"password": h.passwd}); r.Code != 200 {
		t.Fatalf("reauth: %d %s", r.Code, r.Body)
	}
	var tok struct {
		Secret string `json:"secret"`
	}
	bob.do("POST", "/api/v1/me/tokens", map[string]any{"name": "laptop", "scopes": []string{"read"}}).json(&tok)
	tc := &client{h: h, bearer: tok.Secret, ip: "203.0.113.9:1"}
	if r := tc.do("GET", "/api/v1/my/targets", nil); r.Code != 200 {
		t.Fatalf("token: %d", r.Code)
	}
	if r := alice.do("PATCH", "/api/v1/users/bob", map[string]any{"password": "a-new-password-1"}); r.Code != 200 {
		t.Fatalf("reset: %d %s", r.Code, r.Body)
	}
	if r := bob.do("GET", "/api/v1/me", nil); r.Code != 401 {
		t.Fatalf("web session survived the password reset: %d", r.Code)
	}
	if r := tc.do("GET", "/api/v1/my/targets", nil); r.Code != 401 {
		t.Fatalf("API token survived the password reset: %d", r.Code)
	}
	// changing one's own password keeps the current session
	h.clock.Advance(31 * time.Second)
	alice.do("POST", "/api/v1/auth/reauth", map[string]any{"password": h.passwd, "totp": h.code("alice")})
	if r := alice.do("PATCH", "/api/v1/users/alice", map[string]any{"password": "a-new-password-2"}); r.Code != 200 {
		t.Fatalf("own password: %d %s", r.Code, r.Body)
	}
	if r := alice.do("GET", "/api/v1/me", nil); r.Code != 200 {
		t.Fatalf("own session ended: %d", r.Code)
	}
	// disabling ends web sessions, tokens and certificates
	bob2 := h.client()
	r := bob2.do("POST", "/api/v1/auth/login", map[string]string{"username": "bob", "password": "a-new-password-1"})
	if r.Code != 200 {
		t.Fatalf("login with new password: %d", r.Code)
	}
	if r = alice.do("POST", "/api/v1/users/bob/disable", nil); r.Code != 200 {
		t.Fatalf("disable: %d", r.Code)
	}
	if r = bob2.do("GET", "/api/v1/me", nil); r.Code != 401 {
		t.Fatalf("session of disabled user: %d", r.Code)
	}
	if !contains(h.ca.revoked, mustUser(h, "bob").ID) {
		t.Fatal("certificates of disabled user not revoked")
	}
}

// M4: re-auth and dual control apply per settings key, whatever endpoint changes it; redirecting a
// required sink and weakening security toggles are gated.
func TestSecSettingsPerKeyRules(t *testing.T) {
	h := newHarness(t)
	h.user("alice", core.RoleAdmin)
	alice := h.login("alice")
	sinks := []map[string]any{{"id": "s1", "kind": "syslog", "enabled": true, "required": true, "options": map[string]any{"address": "192.0.2.50:514"}}}
	if r := alice.do("PATCH", "/api/v1/settings", map[string]any{KeySinks: sinks, KeyRequireSameIP: true, KeyTSA: "https://tsa.example.com",
		"notify.webhooks": []map[string]any{{"id": "wh1", "url": "https://hooks.example.com/ferret"}}}); r.Code != 200 {
		t.Fatalf("setup: %d %s", r.Code, r.Body)
	}
	_ = h.st.SetSetting(context.Background(), KeySinks, h.aud.sinks) // the audit stream persists its config
	if r := alice.do("PATCH", "/api/v1/settings", map[string]any{KeyDualControl: true}); r.Code != 200 {
		t.Fatalf("dual control: %d %s", r.Code, r.Body)
	}
	h.clock.Advance(11 * time.Minute)
	sinks[0]["options"] = map[string]any{"address": "198.51.100.66:514"}
	if r := alice.do("PUT", "/api/v1/audit/sinks", sinks); r.Code != 403 || r.errCode() != CodeReauth {
		t.Fatalf("PUT sinks without re-auth: %d %s", r.Code, r.Body)
	}
	if r := alice.do("PATCH", "/api/v1/settings", map[string]any{KeySinks: sinks}); r.Code != 403 || r.errCode() != CodeReauth {
		t.Fatalf("PATCH sinks bypasses the re-auth: %d %s", r.Code, r.Body)
	}
	if r := alice.do("PATCH", "/api/v1/settings", map[string]any{KeyRetentionAudit: 400}); r.Code != 403 || r.errCode() != CodeReauth {
		t.Fatalf("retention without re-auth: %d %s", r.Code, r.Body)
	}
	if r := alice.do("PATCH", "/api/v1/settings", map[string]any{KeyBanner: "hello\n"}); r.Code != 200 {
		t.Fatalf("banner needs no re-auth: %d %s", r.Code, r.Body)
	}
	h.clock.Advance(31 * time.Second)
	if r := alice.do("POST", "/api/v1/auth/reauth", map[string]any{"password": h.passwd, "totp": h.code("alice")}); r.Code != 200 {
		t.Fatalf("reauth: %d %s", r.Code, r.Body)
	}
	// redirecting a required sink is weakening → proposal
	if r := alice.do("PATCH", "/api/v1/settings", map[string]any{KeySinks: sinks}); r.Code != 202 {
		t.Fatalf("sink destination changed without dual control: %d %s", r.Code, r.Body)
	}
	if h.aud.sinks[0].Options["address"] != "192.0.2.50:514" {
		t.Fatalf("sink redirected: %v", h.aud.sinks)
	}
	// weakening toggles, removing tsa_url and webhooks → proposals
	r := alice.do("PATCH", "/api/v1/settings", map[string]any{KeyRequireSameIP: false, KeyBrowserLogin: true, KeyTSA: "", "notify.webhooks": []any{}})
	var body struct {
		Proposals []store.Proposal `json:"proposals"`
	}
	r.json(&body)
	keys := []string{}
	for _, p := range body.Proposals {
		keys = append(keys, p.Key)
	}
	for _, k := range []string{KeyRequireSameIP, KeyTSA, "notify.webhooks"} {
		if !contains(keys, k) {
			t.Fatalf("%s weakened without dual control (proposals %v, %d %s)", k, keys, r.Code, r.Body)
		}
	}
	_ = h.st.SetSetting(context.Background(), KeyBrowserLogin, false)
	r = alice.do("PATCH", "/api/v1/settings", map[string]any{KeyBrowserLogin: true, KeySSOOnly: false})
	if r.Code != 202 {
		t.Fatalf("browser_login false→true must be gated: %d %s", r.Code, r.Body)
	}
	var settings map[string]any
	alice.do("GET", "/api/v1/settings", nil).json(&settings)
	if settings[KeyRequireSameIP] != true || settings[KeyTSA] != "https://tsa.example.com" || settings[KeyBrowserLogin] != false {
		t.Fatalf("weakening applied immediately: %v", settings)
	}
}

// M4: adding a second factor or passkey needs a re-auth (a stolen cookie must not yield a
// permanent passkey).
func TestSecAddFactorNeedsReauth(t *testing.T) {
	h := newHarness(t)
	h.user("bob")
	c := h.login("bob")
	h.clock.Advance(11 * time.Minute)
	for _, p := range []string{"/api/v1/me/mfa/webauthn/begin", "/api/v1/me/mfa/totp/begin", "/api/v1/me/mfa/webauthn/finish", "/api/v1/me/mfa/totp/finish"} {
		if r := c.do("POST", p, map[string]any{}); r.Code != 403 || r.errCode() != CodeReauth {
			t.Fatalf("%s without re-auth: %d %s", p, r.Code, r.Body)
		}
	}
	h.clock.Advance(time.Second)
	if r := c.do("POST", "/api/v1/auth/reauth", map[string]any{"password": h.passwd}); r.Code != 200 {
		t.Fatalf("reauth: %d", r.Code)
	}
	if r := c.do("POST", "/api/v1/me/mfa/webauthn/begin", nil); r.Code != 200 {
		t.Fatalf("after re-auth: %d %s", r.Code, r.Body)
	}
}

// M2: one-click consent phishing of a browser login. The attacker starts `ssh root@db01@ferret`
// from their own address and sends the link to a victim.
func TestSecLoginApprovalNeedsFreshAuthAndIPAck(t *testing.T) {
	h := newHarness(t)
	h.user("bob")
	bc := h.login("bob") // password only
	ap := h.srv.o.Approvals
	ctx := context.Background()
	begin := func() *core.LoginApproval {
		la, err := ap.Begin(ctx, core.LoginApprovalRequest{Purpose: core.ApprovalLogin, SourceIP: "198.51.100.66", ClientVersion: "SSH-2.0-OpenSSH_10.2", TargetName: "db01", Login: "root"})
		if err != nil {
			t.Fatal(err)
		}
		return la
	}
	la := begin()
	ack := map[string]any{"acknowledge_source_ip": "198.51.100.66"}
	if r := bc.do("POST", "/api/v1/approvals/"+la.Code+"/approve", ack); r.Code != 403 || r.errCode() != CodeReauth {
		t.Fatalf("approved with a password-only session: %d %s", r.Code, r.Body)
	}
	h.enrollTOTP(bc, "bob") // fresh password+TOTP
	if r := bc.do("POST", "/api/v1/approvals/"+la.Code+"/approve", nil); r.Code != 400 {
		t.Fatalf("approved from another address without acknowledging the SSH source: %d %s", r.Code, r.Body)
	}
	if r := bc.do("POST", "/api/v1/approvals/"+la.Code+"/approve", map[string]any{"acknowledge_source_ip": "203.0.113.9"}); r.Code != 400 {
		t.Fatalf("wrong acknowledgement accepted: %d %s", r.Code, r.Body)
	}
	h.clock.Advance(6 * time.Minute)
	if r := bc.do("POST", "/api/v1/approvals/"+la.Code+"/approve", ack); r.Code != 403 || r.errCode() != CodeReauth {
		t.Fatalf("approved with a 6 minutes old authentication: %d %s", r.Code, r.Body)
	}
	ap.Cancel(la.ID)
	la = begin()
	h.clock.Advance(31 * time.Second)
	bc.do("POST", "/api/v1/auth/reauth", map[string]any{"password": h.passwd, "totp": h.code("bob")})
	if r := bc.do("POST", "/api/v1/approvals/"+la.Code+"/approve", ack); r.Code != 204 {
		t.Fatalf("fresh approval with acknowledgement: %d %s", r.Code, r.Body)
	}
}

// M2/L6: an SSO session only counts as fresh if the IdP asserted auth_time.
func TestSecLoginApprovalSSOFreshness(t *testing.T) {
	idp := authtest.NewIdP()
	defer idp.Server.Close()
	h := oidcHarness(t, idp)
	idp.SetClaims(map[string]any{"sub": "sub-bob", "preferred_username": "bob", "groups": []any{"db-team"}})
	ap := h.srv.o.Approvals
	for _, omit := range []bool{true, false} {
		idp.OmitAuthTime = omit
		c := h.client()
		if _, err := ssoLogin(t, h, idp, c, ""); err != nil {
			t.Fatal(err)
		}
		c.adopt(c.do("GET", "/api/v1/me", nil))
		la, _ := ap.Begin(context.Background(), core.LoginApprovalRequest{Purpose: core.ApprovalLogin, SourceIP: "203.0.113.9", TargetName: "db01", Login: "bob"})
		r := c.do("POST", "/api/v1/approvals/"+la.Code+"/approve", nil)
		if omit && (r.Code != 403 || r.errCode() != CodeReauth) {
			t.Fatalf("SSO session without auth_time counted as fresh: %d %s", r.Code, r.Body)
		}
		if !omit && r.Code != 204 {
			t.Fatalf("fresh SSO login: %d %s", r.Code, r.Body)
		}
		ap.Cancel(la.ID)
	}
}

// M3: a pre-provisioned SSO user is not linked to whoever arrives with the same name or the local
// part of an unverified e-mail address; linking works by subject or verified exact e-mail.
func TestSecOIDCPreProvisionedLinking(t *testing.T) {
	idp := authtest.NewIdP()
	defer idp.Server.Close()
	h := oidcHarness(t, idp)
	h.user("root", core.RoleAdmin)
	root := h.login("root")
	if r := root.do("POST", "/api/v1/users", map[string]any{"name": "alice", "source": "oidc:corp"}); r.Code != 201 {
		t.Fatalf("pre-provision: %d %s", r.Code, r.Body)
	}
	if r := root.do("PUT", "/api/v1/users/alice/roles", map[string]any{"roles": []string{"user", "auditor"}}); r.Code != 200 {
		t.Fatalf("roles: %d %s", r.Code, r.Body)
	}
	alice := mustUser(h, "alice")
	attempts := []map[string]any{
		{"sub": "sub-mallory", "email": "alice@evil.example", "email_verified": false, "groups": []any{"db-team"}},
		{"sub": "sub-mallory", "email": "alice@evil.example", "groups": []any{"db-team"}},
		{"sub": "sub-mallory", "preferred_username": "alice", "email": "alice@evil.example", "email_verified": true, "groups": []any{"db-team"}},
	}
	for i, claims := range attempts {
		idp.SetClaims(claims)
		c := h.client()
		loc, _ := ssoLogin(t, h, idp, c, "")
		if !strings.HasPrefix(loc, "/login?error=") {
			t.Fatalf("attempt %d: logged in: %s", i, loc)
		}
		if has, _ := h.st.HasIdentity(context.Background(), alice.ID, "corp"); has {
			t.Fatalf("attempt %d: attacker linked to the pre-provisioned account", i)
		}
	}

	// pre-provisioned with the subject: linked on first login
	if r := root.do("POST", "/api/v1/users", map[string]any{"name": "dave", "source": "oidc:corp", "subject": "sub-dave"}); r.Code != 201 {
		t.Fatalf("pre-provision with subject: %d %s", r.Code, r.Body)
	}
	if r := root.do("POST", "/api/v1/users", map[string]any{"name": "dave2", "source": "oidc:corp", "subject": "sub-dave"}); r.Code != 409 {
		t.Fatalf("subject linked twice: %d %s", r.Code, r.Body)
	}
	idp.SetClaims(map[string]any{"sub": "sub-dave", "preferred_username": "dave.other", "groups": []any{"db-team"}})
	c := h.client()
	if loc, _ := ssoLogin(t, h, idp, c, ""); strings.HasPrefix(loc, "/login?error=") {
		t.Fatalf("login by subject: %s", loc)
	}
	var me map[string]any
	c.do("GET", "/api/v1/me", nil).json(&me)
	if me["user"].(map[string]any)["name"] != "dave" {
		t.Fatalf("subject not linked: %v", me["user"])
	}

	// pre-provisioned with an expected e-mail: linked only for that verified address
	if r := root.do("POST", "/api/v1/users", map[string]any{"name": "erin", "source": "oidc:corp", "email": "erin@example.com"}); r.Code != 201 {
		t.Fatalf("pre-provision with email: %d %s", r.Code, r.Body)
	}
	idp.SetClaims(map[string]any{"sub": "sub-erin", "preferred_username": "erin", "email": "erin@example.com", "email_verified": true, "groups": []any{"db-team"}})
	c = h.client()
	if loc, _ := ssoLogin(t, h, idp, c, ""); strings.HasPrefix(loc, "/login?error=") {
		t.Fatalf("login by verified email: %s", loc)
	}
	if has, _ := h.st.HasIdentity(context.Background(), mustUser(h, "erin").ID, "corp"); !has {
		t.Fatal("verified email not linked")
	}
}

// L4: /me/tokens cannot mint cli tokens; token-based certificate renewal checks SSO freshness for
// SSO users; IdP logout revokes ferret-login tokens.
func TestSecCLITokens(t *testing.T) {
	idp := authtest.NewIdP()
	defer idp.Server.Close()
	h := oidcHarness(t, idp)
	h.user("bob")
	bc := h.login("bob")
	if r := bc.do("POST", "/api/v1/me/tokens", map[string]any{"name": "laptop", "scopes": []string{"cli"}, "expires_in": "8760h"}); r.Code != 400 {
		t.Fatalf("long-lived cli token minted: %d %s", r.Code, r.Body)
	}

	idp.SetClaims(map[string]any{"sub": "sub-alice", "preferred_username": "alice", "groups": []any{"db-team"}, "sid": "sid-a"})
	c := h.client()
	if _, err := ssoLogin(t, h, idp, c, ""); err != nil {
		t.Fatal(err)
	}
	c.adopt(c.do("GET", "/api/v1/me", nil))
	verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	r := c.do("POST", "/api/v1/cli/authorize", map[string]any{"port": 45000, "state": "abcdefghijklmnop", "code_challenge": PKCEChallenge(verifier), "code_challenge_method": "S256"})
	var m map[string]string
	r.json(&m)
	u, _ := url.Parse(m["redirect_url"])
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	sp, _ := ssh.NewPublicKey(pub)
	pk := string(ssh.MarshalAuthorizedKey(sp))
	var ex certResponse
	if r = h.client().do("POST", "/api/v1/cli/exchange", map[string]any{"code": u.Query().Get("code"), "code_verifier": verifier, "public_key": pk}); r.Code != 200 {
		t.Fatalf("exchange: %d %s", r.Code, r.Body)
	}
	r.json(&ex)
	tc := &client{h: h, bearer: ex.Token, ip: "203.0.113.9:1"}
	if r = tc.do("POST", "/api/v1/certs/user", map[string]any{"public_key": pk}); r.Code != 200 {
		t.Fatalf("renew: %d %s", r.Code, r.Body)
	}
	alice := mustUser(h, "alice")
	old := h.clock.Now().Add(-13 * time.Hour)
	alice.LastSSOAt = &old
	_ = h.st.UpdateUser(context.Background(), alice)
	if r = tc.do("POST", "/api/v1/certs/user", map[string]any{"public_key": pk}); r.Code != 403 || r.errCode() != CodeReauth {
		t.Fatalf("renewal with stale SSO: %d %s", r.Code, r.Body)
	}
	now := h.clock.Now()
	alice.LastSSOAt = &now
	_ = h.st.UpdateUser(context.Background(), alice)
	form := url.Values{"logout_token": {idp.LogoutToken("", "sid-a")}}
	req := httptest.NewRequest("POST", origin+"/auth/oidc/corp/backchannel-logout", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	h.srv.ServeHTTP(rec, req)
	if r = tc.do("POST", "/api/v1/certs/user", map[string]any{"public_key": pk}); r.Code != 401 {
		t.Fatalf("ferret login token survived the IdP logout: %d %s", r.Code, r.Body)
	}
}

// L6: an OIDC re-auth without auth_time is not fresh; a refresh without ID token re-checks
// allowed_groups via userinfo (or fails); IdP groups are namespaced by the provider.
func TestSecOIDCRevalidationGaps(t *testing.T) {
	idp := authtest.NewIdP()
	defer idp.Server.Close()
	h := oidcHarness(t, idp)
	ctx := context.Background()
	// a local group with the same name as an IdP group stays local
	local := &core.Group{Name: "db-team"}
	_ = h.st.CreateGroup(ctx, local)
	claims := map[string]any{"sub": "sub-bob", "preferred_username": "bob", "groups": []any{"db-team"}}
	idp.SetClaims(claims)
	c := h.client()
	if _, err := ssoLogin(t, h, idp, c, ""); err != nil {
		t.Fatal(err)
	}
	var me map[string]any
	c.do("GET", "/api/v1/me", nil).json(&me)
	if g := toStrings(me["groups"]); contains(g, "db-team") || !contains(g, "corp:db-team") {
		t.Fatalf("IdP group not namespaced: %v", g)
	}

	idp.OmitAuthTime = true
	if loc, _ := ssoLogin(t, h, idp, c, "?reauth=1"); !strings.Contains(loc, "reauth_not_fresh") {
		t.Fatalf("re-auth without auth_time accepted: %s", loc)
	}
	idp.OmitAuthTime = false
	c = h.client()
	if _, err := ssoLogin(t, h, idp, c, ""); err != nil {
		t.Fatal(err)
	}

	idp.RefreshWithoutIDToken = true
	idp.UserInfo = map[string]any{"sub": "sub-bob", "groups": []any{"db-team"}}
	h.clock.Advance(auth.RefreshInterval + time.Minute)
	_ = h.auth.OIDC.RevalidateOnce(ctx)
	if r := c.do("GET", "/api/v1/me", nil); r.Code != 200 {
		t.Fatalf("still allowed per userinfo, but session dropped: %d", r.Code)
	}
	idp.UserInfo = map[string]any{"sub": "sub-bob", "groups": []any{"contractors"}}
	h.clock.Advance(auth.RefreshInterval + time.Minute)
	_ = h.auth.OIDC.RevalidateOnce(ctx)
	if r := c.do("GET", "/api/v1/me", nil); r.Code != 401 {
		t.Fatalf("removed from allowed_groups, session alive: %d", r.Code)
	}
	c = h.client()
	idp.RefreshWithoutIDToken = false
	if _, err := ssoLogin(t, h, idp, c, ""); err != nil {
		t.Fatal(err)
	}
	idp.RefreshWithoutIDToken, idp.UserInfo = true, nil // userinfo unavailable → revalidation failed
	h.clock.Advance(auth.RefreshInterval + time.Minute)
	_ = h.auth.OIDC.RevalidateOnce(ctx)
	if r := c.do("GET", "/api/v1/me", nil); r.Code != 401 {
		t.Fatalf("refresh without ID token and without userinfo kept the session: %d", r.Code)
	}
}

// L9: /metrics is not public.
func TestSecMetricsNotPublic(t *testing.T) {
	h := newHarness(t)
	h.user("alice", core.RoleAdmin)
	h.user("bob")
	h.user("carol", core.RoleAuditor)
	if r := h.client().do("GET", "/metrics", nil); r.Code != 401 {
		t.Fatalf("anonymous metrics: %d", r.Code)
	}
	if r := h.login("bob").do("GET", "/metrics", nil); r.Code != 403 {
		t.Fatalf("user metrics: %d", r.Code)
	}
	alice := h.login("alice")
	if r := alice.do("GET", "/metrics", nil); r.Code != 200 || !strings.Contains(r.Body.String(), "ferret_live_sessions") {
		t.Fatalf("admin metrics: %d", r.Code)
	}
	carol := h.login("carol")
	var tok struct {
		Secret string `json:"secret"`
	}
	carol.do("POST", "/api/v1/me/tokens", map[string]any{"name": "prometheus", "scopes": []string{"metrics"}}).json(&tok)
	if r := (&client{h: h, bearer: tok.Secret, ip: "192.0.2.77:1"}).do("GET", "/metrics", nil); r.Code != 200 {
		t.Fatalf("auditor metrics token: %d %s", r.Code, r.Body)
	}
	alice.do("POST", "/api/v1/me/tokens", map[string]any{"name": "ci", "scopes": []string{"read"}}).json(&tok)
	if r := (&client{h: h, bearer: tok.Secret, ip: "192.0.2.77:1"}).do("GET", "/metrics", nil); r.Code != 403 {
		t.Fatalf("token without metrics scope: %d", r.Code)
	}
	hm := newHarness(t, func(c *config.Config) { c.Listen.Metrics = "127.0.0.1:9100" })
	hm.user("alice", core.RoleAdmin)
	if r := hm.login("alice").do("GET", "/metrics", nil); r.Code != 404 {
		t.Fatalf("metrics on the main listener despite listen.metrics: %d", r.Code)
	}
}

// L9: request bodies are bounded in time; SSE streams outlive the read/write timeouts.
func TestSecHTTPTimeouts(t *testing.T) {
	h := newHarness(t)
	h.user("bob")
	bob := h.login("bob")
	oldR, oldW, oldPing := HTTPReadTimeout, HTTPWriteTimeout, SSEPing
	HTTPReadTimeout, HTTPWriteTimeout, SSEPing = 300*time.Millisecond, 300*time.Millisecond, 100*time.Millisecond
	defer func() { HTTPReadTimeout, HTTPWriteTimeout, SSEPing = oldR, oldW, oldPing }()
	ts := httptest.NewUnstartedServer(h.srv)
	ts.Config = NewHTTPServer(h.srv, nil)
	ts.Start()
	defer ts.Close()

	// slow body: the server gives up after ReadTimeout
	conn, err := net.Dial("tcp", ts.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fmt.Fprintf(conn, "POST /api/v1/auth/login HTTP/1.1\r\nHost: ferret.example.com\r\nContent-Type: application/json\r\nContent-Length: 1000\r\n\r\n{")
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	start := time.Now()
	_, _ = io.ReadAll(conn)
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("slow body kept the connection for %s", d)
	}

	// SSE keeps running past the timeouts
	req, _ := http.NewRequest("GET", ts.URL+"/api/v1/events", nil)
	req.AddCookie(&http.Cookie{Name: auth.CookieName, Value: bob.cookie})
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	sseStart := time.Now()
	last := make(chan time.Duration, 1)
	go func() {
		sc := bufio.NewScanner(resp.Body)
		var at time.Duration
		for sc.Scan() {
			at = time.Since(sseStart)
		}
		last <- at
	}()
	time.Sleep(1200 * time.Millisecond)
	resp.Body.Close()
	if at := <-last; at < 900*time.Millisecond {
		t.Fatalf("SSE stream cut by the server timeouts (last data after %s)", at)
	}
}

// assume_fresh_reauth: for IdPs without auth_time (e.g. Dex) an explicit re-auth round trip counts
// as fresh only when configured; a normal login without auth_time never does.
func TestOIDCAssumeFreshReauth(t *testing.T) {
	idp := authtest.NewIdP()
	defer idp.Server.Close()
	h := newHarness(t, func(c *config.Config) {
		c.OIDC = []config.OIDCProvider{{ID: "corp", Name: "Corp SSO", Issuer: idp.Issuer(), ClientID: idp.ClientID, ClientSecret: idp.ClientSecret,
			Scopes: []string{"openid", "profile", "email", "groups"}, GroupsClaim: "groups", UsernameClaim: "preferred_username",
			AllowedGroups: []string{"db-team"}, AssumeFreshReauth: true}}
	})
	h.user("admin0", core.RoleAdmin)
	idp.SetClaims(map[string]any{"sub": "sub-bob", "preferred_username": "bob", "groups": []any{"db-team"}})
	idp.OmitAuthTime = true
	c := h.client()
	if _, err := ssoLogin(t, h, idp, c, ""); err != nil {
		t.Fatal(err)
	}
	if loc, _ := ssoLogin(t, h, idp, c, "?reauth=1"); strings.Contains(loc, "reauth_not_fresh") {
		t.Fatalf("configured provider: explicit re-auth without auth_time rejected: %s", loc)
	}
}
