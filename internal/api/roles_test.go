package api

import (
	"testing"

	"github.com/devpatf/ferret/internal/core"
)

func TestRoleMatrix(t *testing.T) {
	h := newHarness(t)
	h.user("alice", core.RoleAdmin)
	h.user("bob")
	h.user("carol", core.RoleAuditor)
	clients := map[string]*client{"anon": h.client(), "user": h.login("bob"), "auditor": h.login("carol"), "admin": h.login("alice")}

	const ok, unauth, forbid = 0, 401, 403
	type row struct {
		method, path string
		body         any
		want         map[string]int // role → ok|401|403
	}
	all := func(anon, user, auditor, admin int) map[string]int {
		return map[string]int{"anon": anon, "user": user, "auditor": auditor, "admin": admin}
	}
	rows := []row{
		{"GET", "/api/v1/me", nil, all(unauth, ok, ok, ok)},
		{"GET", "/api/v1/my/targets", nil, all(unauth, ok, ok, ok)},
		{"GET", "/api/v1/my/requests", nil, all(unauth, ok, ok, ok)},
		{"GET", "/api/v1/requests", nil, all(unauth, ok, ok, ok)},
		{"GET", "/api/v1/grants", nil, all(unauth, ok, ok, ok)},
		{"GET", "/api/v1/me/ssh-config", nil, all(unauth, ok, ok, ok)},
		{"GET", "/api/v1/sessions", nil, all(unauth, ok, ok, ok)},
		{"GET", "/api/v1/targets", nil, all(unauth, forbid, forbid, ok)},
		{"POST", "/api/v1/targets", map[string]any{"name": "db01", "address": "192.0.2.10"}, all(unauth, forbid, forbid, ok)},
		{"GET", "/api/v1/users", nil, all(unauth, forbid, forbid, ok)},
		{"POST", "/api/v1/users", map[string]any{"name": "dave"}, all(unauth, forbid, forbid, ok)},
		{"GET", "/api/v1/groups", nil, all(unauth, forbid, forbid, ok)},
		{"GET", "/api/v1/policies", nil, all(unauth, forbid, forbid, ok)},
		{"POST", "/api/v1/policies/simulate", map[string]any{"user": "bob", "target": "db01"}, all(unauth, forbid, forbid, ok)},
		{"GET", "/api/v1/identity-providers", nil, all(unauth, forbid, forbid, ok)},
		{"GET", "/api/v1/tickets", nil, all(unauth, forbid, forbid, ok)},
		{"POST", "/api/v1/tickets", map[string]any{"target": "db01"}, all(unauth, forbid, forbid, ok)},
		{"PATCH", "/api/v1/settings", map[string]any{"security.require_same_ip": true}, all(unauth, forbid, forbid, ok)},
		{"GET", "/api/v1/settings", nil, all(unauth, forbid, ok, ok)},
		{"GET", "/api/v1/dual-control", nil, all(unauth, forbid, ok, ok)},
		{"GET", "/api/v1/ca", nil, all(unauth, forbid, ok, ok)},
		{"POST", "/api/v1/ca/rotate", map[string]any{"which": "user"}, all(unauth, forbid, forbid, ok)},
		{"GET", "/api/v1/audit/sinks", nil, all(unauth, forbid, ok, ok)},
		{"PUT", "/api/v1/audit/sinks", []any{}, all(unauth, forbid, forbid, ok)},
		{"GET", "/api/v1/audit/events", nil, all(unauth, forbid, ok, forbid)},
		{"GET", "/api/v1/audit/events/1", nil, all(unauth, forbid, ok, forbid)},
		{"POST", "/api/v1/audit/export", map[string]any{}, all(unauth, forbid, ok, forbid)},
		{"GET", "/api/v1/integrity", nil, all(unauth, forbid, ok, ok)},
		{"GET", "/api/v1/integrity/checkpoints", nil, all(unauth, forbid, ok, ok)},
		{"POST", "/api/v1/integrity/verify", map[string]any{}, all(unauth, forbid, ok, forbid)},
		{"POST", "/api/v1/sessions/s_x/terminate", map[string]any{"reason": "x"}, all(unauth, forbid, forbid, ok)},
		{"GET", "/api/v1/sessions/s_x/recording", nil, all(unauth, forbid, ok, forbid)}, // admins need admins_view_recordings
		{"GET", "/api/v1/recordings/search?q=x", nil, all(unauth, forbid, ok, forbid)},
		{"POST", "/api/v1/certs/user", map[string]any{"public_key": "x"}, all(unauth, forbid, forbid, forbid)}, // cli tokens only
	}
	for _, rw := range rows {
		for role, want := range rw.want {
			r := clients[role].do(rw.method, rw.path, rw.body)
			got := r.Code
			switch want {
			case ok:
				if got == 401 || got == 403 {
					t.Errorf("%s %s as %s: got %d (%s), want access", rw.method, rw.path, role, got, r.Body)
				}
			default:
				if got != want {
					t.Errorf("%s %s as %s: got %d, want %d", rw.method, rw.path, role, got, want)
				}
			}
		}
	}
}

// TestIDOR checks that object-level authorization holds across users.
func TestIDOR(t *testing.T) {
	h := newHarness(t)
	h.user("bob")
	h.user("dave")
	bob, dave := h.login("bob"), h.login("dave")
	r := bob.do("POST", "/api/v1/me/keys", map[string]any{"public_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHVIAi0lTG/KvO6NpkLFHrFKrDuntuoOBMBQCJuOL5fK bob@example"})
	if r.Code != 201 {
		t.Fatalf("add key: %d %s", r.Code, r.Body)
	}
	var k core.SSHKey
	r.json(&k)
	if r = dave.do("DELETE", "/api/v1/me/keys/"+k.ID, nil); r.Code != 404 {
		t.Fatalf("foreign key delete: %d", r.Code)
	}
	// sessions of others are invisible to plain users
	_ = h.st.CreateSession(t.Context(), &core.Session{ID: "s_bob", UserID: mustUser(h, "bob").ID, UserName: "bob", TargetName: "db01", Login: "root", ClientIP: "203.0.113.9", Via: core.ViaDirect})
	if r = dave.do("GET", "/api/v1/sessions/s_bob", nil); r.Code != 404 {
		t.Fatalf("foreign session: %d", r.Code)
	}
	if r = bob.do("GET", "/api/v1/sessions/s_bob", nil); r.Code != 200 {
		t.Fatalf("own session: %d", r.Code)
	}
	var l struct {
		Items []SessionView `json:"items"`
	}
	dave.do("GET", "/api/v1/sessions?user=bob", nil).json(&l)
	if len(l.Items) != 0 {
		t.Fatal("user filter must not reveal other users' sessions")
	}
}

func mustUser(h *harness, name string) *core.User {
	u, err := h.st.GetUserByName(h.t.Context(), name)
	if err != nil {
		h.t.Fatal(err)
	}
	return u
}

// TestSessionDetailCanView checks can_view_recording: auditors yes, admins only with admins_view_recordings.
func TestSessionDetailCanView(t *testing.T) {
	h := newHarness(t)
	h.user("alice", core.RoleAdmin)
	h.user("carol", core.RoleAuditor)
	_ = h.st.CreateSession(t.Context(), &core.Session{ID: "s_x", UserID: mustUser(h, "alice").ID, UserName: "alice", TargetName: "db01", Login: "root", ClientIP: "203.0.113.9", Via: core.ViaDirect})
	for name, want := range map[string]bool{"alice": false, "carol": true} {
		var d struct {
			CanView *bool `json:"can_view_recording"`
		}
		r := h.login(name).do("GET", "/api/v1/sessions/s_x", nil)
		if r.Code != 200 {
			t.Fatalf("%s: %d %s", name, r.Code, r.Body)
		}
		r.json(&d)
		if d.CanView == nil || *d.CanView != want {
			t.Fatalf("%s: can_view_recording = %v, want %v", name, d.CanView, want)
		}
	}
}
