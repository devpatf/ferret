package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/devpatf/ferret/internal/core"
)

// NewTest opens a migrated store in a temp dir (exported for other packages' tests via storetest).
func newTest(t *testing.T) *Store {
	t.Helper()
	s, err := OpenState(context.Background(), filepath.Join(t.TempDir(), "ferret.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestUsersGroupsRoles(t *testing.T) {
	ctx := context.Background()
	s := newTest(t)
	u := &core.User{Name: "alice", Email: "alice@example.com"}
	if err := s.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateUser(ctx, &core.User{Name: "ALICE"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("case-insensitive unique name expected, got %v", err)
	}
	g := &core.Group{Name: "db-team"}
	if err := s.CreateGroup(ctx, g); err != nil {
		t.Fatal(err)
	}
	_ = s.AddGroupMember(ctx, g.ID, u.ID)
	_ = s.BindRole(ctx, core.RoleAuditor, "group", g.ID)
	_ = s.BindRole(ctx, core.RoleUser, "user", u.ID)
	id, err := s.IdentityFor(ctx, u, core.AuthPublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if len(id.Groups) != 1 || !id.HasRole(core.RoleAuditor) || !id.HasRole(core.RoleUser) {
		t.Fatalf("identity: %+v", id)
	}
	// IdP sync must not join a local group with the same name
	if err := s.SyncIdPGroups(ctx, u.ID, []string{"db-team", "idp-only"}); err != nil {
		t.Fatal(err)
	}
	names, _ := s.UserGroupNames(ctx, u.ID)
	if len(names) != 2 {
		t.Fatalf("groups after sync: %v", names)
	}
	if err := s.SyncIdPGroups(ctx, u.ID, nil); err != nil {
		t.Fatal(err)
	}
	names, _ = s.UserGroupNames(ctx, u.ID)
	if len(names) != 1 || names[0] != "db-team" {
		t.Fatalf("local membership must survive IdP sync: %v", names)
	}
}

func TestTargetsPoliciesGrantsTickets(t *testing.T) {
	ctx := context.Background()
	s := newTest(t)
	tg := &core.Target{Name: "db01", Address: "192.0.2.10", Tags: map[string]string{"env": "prod"}, Enabled: true}
	if err := s.CreateTarget(ctx, tg); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetTargetByName(ctx, "DB01")
	if err != nil || got.Tags["env"] != "prod" || got.Port != 22 {
		t.Fatalf("target: %+v %v", got, err)
	}
	p := &core.Policy{Name: "p1", Effect: core.EffectAllow, Enabled: true, Logins: []string{"root"}}
	if err := s.CreatePolicy(ctx, p); err != nil {
		t.Fatal(err)
	}
	ps, _ := s.ListPolicies(ctx)
	if len(ps) != 1 || ps[0].Logins[0] != "root" {
		t.Fatalf("policies: %+v", ps)
	}
	u := &core.User{Name: "bob"}
	_ = s.CreateUser(ctx, u)
	now := time.Now().UTC()
	g := &core.Grant{UserID: u.ID, TargetID: tg.ID, Login: "root", ValidFrom: now.Add(-time.Minute), ValidUntil: now.Add(time.Hour), Source: core.GrantFromRequest}
	if err := s.CreateGrant(ctx, g); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ActiveGrant(ctx, u.ID, tg.ID, "root", now); err != nil {
		t.Fatal(err)
	}
	_ = s.RevokeGrant(ctx, g.ID)
	if _, err := s.ActiveGrant(ctx, u.ID, tg.ID, "root", now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("revoked grant still active: %v", err)
	}
	tk := &core.Ticket{SecretHash: "h", TargetID: tg.ID, Login: "root", ValidUntil: now.Add(time.Hour), UsesLeft: 1, CreatedBy: u.ID}
	if err := s.CreateTicket(ctx, tk); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RedeemTicket(ctx, "h", now); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RedeemTicket(ctx, "h", now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("ticket redeemed twice: %v", err)
	}
}
