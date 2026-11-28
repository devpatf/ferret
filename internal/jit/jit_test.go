package jit

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/devpatf/ferret/internal/audit"
	"github.com/devpatf/ferret/internal/core"
	"github.com/devpatf/ferret/internal/ids"
	"github.com/devpatf/ferret/internal/policy"
	"github.com/devpatf/ferret/internal/sessions"
	"github.com/devpatf/ferret/internal/store"
)

type fakeLive struct {
	info       core.Session
	mu         sync.Mutex
	terminated string
}

func (f *fakeLive) Info() core.Session { return f.info }
func (f *fakeLive) Terminate(r string) error {
	f.mu.Lock()
	f.terminated = r
	f.mu.Unlock()
	return nil
}
func (f *fakeLive) Subscribe() (<-chan []byte, func()) { c := make(chan []byte); return c, func() {} }

type env struct {
	st    *store.Store
	svc   *Service
	aud   *audit.Memory
	reg   *sessions.Registry
	db01  *core.Target
	users map[string]*core.User
}

func setup(t *testing.T) *env {
	t.Helper()
	ctx := context.Background()
	st, err := store.OpenState(ctx, filepath.Join(t.TempDir(), "ferret.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	e := &env{st: st, aud: &audit.Memory{}, reg: sessions.NewRegistry(), users: map[string]*core.User{}}
	for _, n := range []string{"alice", "bob", "carol", "dave"} {
		u := &core.User{Name: n}
		if err := st.CreateUser(ctx, u); err != nil {
			t.Fatal(err)
		}
		e.users[n] = u
	}
	team := &core.Group{Name: "db-team"}
	leads := &core.Group{Name: "db-leads"}
	_ = st.CreateGroup(ctx, team)
	_ = st.CreateGroup(ctx, leads)
	_ = st.AddGroupMember(ctx, team.ID, e.users["alice"].ID)
	_ = st.AddGroupMember(ctx, leads.ID, e.users["bob"].ID)
	_ = st.AddGroupMember(ctx, leads.ID, e.users["carol"].ID)
	_ = st.AddGroupMember(ctx, leads.ID, e.users["alice"].ID) // alice is a lead too: still no self-approval
	_ = st.BindRole(ctx, core.RoleAdmin, "user", e.users["dave"].ID)
	e.db01 = &core.Target{Name: "db01", Address: "192.0.2.10", Enabled: true, Tags: map[string]string{"env": "prod"}}
	if err := st.CreateTarget(ctx, e.db01); err != nil {
		t.Fatal(err)
	}
	p := &core.Policy{Name: "db-prod-jit", Effect: core.EffectAllow, Enabled: true, Priority: 10,
		Subjects: core.Subjects{Groups: []string{"db-team"}}, Targets: core.TargetSelector{Names: []string{"db01"}},
		Logins: []string{"root"}, Permissions: core.Permissions{Shell: true},
		Conditions: core.Conditions{RequireApproval: &core.ApprovalSpec{Approvers: core.Subjects{Groups: []string{"db-leads"}}, MaxDuration: core.Duration(4 * time.Hour), Count: 2}}}
	if err := policy.Validate(p); err != nil {
		t.Fatal(err)
	}
	if err := st.CreatePolicy(ctx, p); err != nil {
		t.Fatal(err)
	}
	e.svc = New(Options{Store: st, Authz: policy.New(st), Audit: e.aud, Registry: e.reg})
	return e
}

func (e *env) id(t *testing.T, name string) *core.Identity {
	t.Helper()
	id, err := e.st.IdentityFor(context.Background(), e.users[name], core.AuthOIDC)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestRequestApproveCountNoSelfApproval(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	alice := e.id(t, "alice")
	if _, err := e.svc.Create(ctx, alice, "db01", "root", 8*time.Hour, "incident 42"); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("too long duration: %v", err)
	}
	if _, err := e.svc.Create(ctx, alice, "db01", "root", time.Hour, ""); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("empty reason: %v", err)
	}
	if _, err := e.svc.Create(ctx, e.id(t, "bob"), "db01", "root", time.Hour, "x"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("bob has no matching policy: %v", err)
	}
	r, err := e.svc.Create(ctx, alice, "db01", "root", 2*time.Hour, "incident 42")
	if err != nil {
		t.Fatal(err)
	}
	if r.Required != 2 || r.Status != core.RequestPending {
		t.Fatalf("%+v", r)
	}
	if _, err := e.svc.Create(ctx, alice, "db01", "root", time.Hour, "again"); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate: %v", err)
	}
	if _, err := e.svc.Decide(ctx, alice, r.ID, core.RequestApproved, ""); !errors.Is(err, ErrForbidden) {
		t.Fatalf("self approval must fail: %v", err)
	}
	if _, err := e.svc.Decide(ctx, e.id(t, "dave"), r.ID, core.RequestApproved, ""); !errors.Is(err, ErrForbidden) {
		t.Fatalf("admin who is not an approver: %v", err)
	}
	r, err = e.svc.Decide(ctx, e.id(t, "bob"), r.ID, core.RequestApproved, "ok")
	if err != nil || r.Status != core.RequestPending {
		t.Fatalf("first approval: %v %+v", err, r)
	}
	if _, err := e.svc.Decide(ctx, e.id(t, "bob"), r.ID, core.RequestApproved, ""); !errors.Is(err, ErrConflict) {
		t.Fatalf("double approval: %v", err)
	}
	r, err = e.svc.Decide(ctx, e.id(t, "carol"), r.ID, core.RequestApproved, "")
	if err != nil || r.Status != core.RequestApproved || r.GrantID == "" {
		t.Fatalf("second approval: %v %+v", err, r)
	}
	d, err := policy.New(e.st).Authorize(ctx, core.AccessQuery{Identity: alice, Target: e.db01, Login: "root", Action: core.ActionShell})
	if err != nil || !d.Allowed || d.GrantID != r.GrantID {
		t.Fatalf("grant not effective: %+v %v", d, err)
	}
	// list visibility
	if l, _ := e.svc.List(ctx, e.id(t, "carol"), ""); len(l) != 1 {
		t.Fatalf("approver list: %d", len(l))
	}
	if l, _ := e.svc.List(ctx, alice, core.RequestPending); len(l) != 0 {
		t.Fatalf("requester must not see own request as decidable: %d", len(l))
	}

	// revoke terminates the live session
	live := &fakeLive{info: core.Session{ID: "s_1", UserID: alice.UserID, TargetID: e.db01.ID, TargetName: "db01", Login: "root", ClientIP: "203.0.113.9"}}
	other := &fakeLive{info: core.Session{ID: "s_2", UserID: e.users["bob"].ID, TargetID: e.db01.ID, Login: "root"}}
	e.reg.Register(live)
	e.reg.Register(other)
	if err := e.svc.RevokeGrant(ctx, e.id(t, "bob"), r.GrantID, "done"); err != nil {
		t.Fatal(err)
	}
	if live.terminated == "" || other.terminated != "" {
		t.Fatalf("termination: live=%q other=%q", live.terminated, other.terminated)
	}
	if err := e.svc.RevokeGrant(ctx, e.id(t, "dave"), r.GrantID, ""); !errors.Is(err, ErrConflict) {
		t.Fatalf("double revoke: %v", err)
	}
	got, _ := e.st.GetRequest(ctx, r.ID)
	if got.Status != core.RequestRevoked {
		t.Fatalf("request status %s", got.Status)
	}
	types := e.aud.Types()
	want := []string{audit.TRequestCreated, audit.TRequestDecided, audit.TRequestDecided, audit.TGrantRevoked, audit.TSessionTerminated}
	if len(types) != len(want) {
		t.Fatalf("events %v", types)
	}
	for i := range want {
		if types[i] != want[i] {
			t.Fatalf("events %v", types)
		}
	}
}

func TestDenyAndCancel(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	alice := e.id(t, "alice")
	r, _ := e.svc.Create(ctx, alice, "db01", "root", time.Hour, "maintenance")
	if _, err := e.svc.Cancel(ctx, e.id(t, "bob"), r.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("foreign cancel: %v", err)
	}
	r, err := e.svc.Decide(ctx, e.id(t, "bob"), r.ID, core.RequestDenied, "no")
	if err != nil || r.Status != core.RequestDenied {
		t.Fatalf("%v %+v", err, r)
	}
	if _, err := e.svc.Cancel(ctx, alice, r.ID); !errors.Is(err, ErrConflict) {
		t.Fatalf("cancel decided: %v", err)
	}
	r2, _ := e.svc.Create(ctx, alice, "db01", "root", time.Hour, "maintenance")
	if r2, err = e.svc.Cancel(ctx, alice, r2.ID); err != nil || r2.Status != core.RequestCanceled {
		t.Fatalf("%v", err)
	}
}

func TestExpiry(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	now := time.Now().UTC()
	g := &core.Grant{UserID: e.users["alice"].ID, TargetID: e.db01.ID, Login: "root", ValidFrom: now.Add(-2 * time.Hour), ValidUntil: now.Add(-time.Minute), Source: core.GrantFromRequest}
	if err := e.st.CreateGrant(ctx, g); err != nil {
		t.Fatal(err)
	}
	live := &fakeLive{info: core.Session{ID: "s_1", UserID: g.UserID, TargetID: e.db01.ID, Login: "root"}}
	e.reg.Register(live)
	old := &core.AccessRequest{UserID: e.users["alice"].ID, TargetID: e.db01.ID, Login: "root", Reason: "x", Duration: core.Duration(time.Hour), CreatedAt: now.Add(-48 * time.Hour)}
	_ = e.st.CreateRequest(ctx, old)
	if err := e.svc.ExpireOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if live.terminated == "" {
		t.Fatal("session of expired grant not terminated")
	}
	got, _ := e.st.GetRequest(ctx, old.ID)
	if got.Status != core.RequestExpired {
		t.Fatalf("request %s", got.Status)
	}
	n := 0
	for _, ty := range e.aud.Types() {
		if ty == audit.TGrantExpired {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("grant.expired events: %v", e.aud.Types())
	}
	// second run does not repeat
	_ = e.svc.ExpireOnce(ctx)
	n = 0
	for _, ty := range e.aud.Types() {
		if ty == audit.TGrantExpired {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("grant.expired repeated: %v", e.aud.Types())
	}
}

func TestTickets(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	admin := e.id(t, "dave")
	if _, _, err := e.svc.CreateTicket(ctx, admin, "db01", "root", "", time.Hour, 1); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("label required: %v", err)
	}
	tk, secret, err := e.svc.CreateTicket(ctx, admin, "db01", "root", "contractor carol", 24*time.Hour, 2)
	if err != nil {
		t.Fatal(err)
	}
	if tk.SecretHash == secret || tk.SecretHash != ids.HashSecret(secret) {
		t.Fatal("only the hash must be stored")
	}
	for _, e2 := range e.aud.Events {
		for _, v := range e2.Data {
			if s, ok := v.(string); ok && s == secret {
				t.Fatal("secret leaked into audit")
			}
		}
	}
	if _, err := e.st.RedeemTicket(ctx, ids.HashSecret(secret), time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.DeleteTicket(ctx, admin, tk.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.RedeemTicket(ctx, ids.HashSecret(secret), time.Now()); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("deleted ticket redeemable: %v", err)
	}
}

func TestAuditFailClosed(t *testing.T) {
	ctx := context.Background()
	e := setup(t)
	e.aud.Fail = errors.New("disk full")
	if _, err := e.svc.Create(ctx, e.id(t, "alice"), "db01", "root", time.Hour, "x"); err == nil {
		t.Fatal("expected failure")
	}
	if l, _ := e.st.ListRequests(ctx, "", "", 10); len(l) != 0 {
		t.Fatal("request stored although audit failed")
	}
}
