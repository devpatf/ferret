package policy

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/devpatf/ferret/internal/core"
)

type fakeSrc struct {
	pols   []*core.Policy
	grants []*core.Grant
}

func (f *fakeSrc) ListPolicies(context.Context) ([]*core.Policy, error) {
	out := make([]*core.Policy, len(f.pols))
	copy(out, f.pols)
	return out, nil
}

func (f *fakeSrc) ActiveGrant(_ context.Context, u, t, l string, at time.Time) (*core.Grant, error) {
	for _, g := range f.grants {
		if g.UserID == u && g.TargetID == t && g.Login == l && g.ActiveAt(at) {
			return g, nil
		}
	}
	return nil, errors.New("not found")
}

var (
	db01   = &core.Target{ID: "t1", Name: "db01", Enabled: true, Tags: map[string]string{"env": "prod", "role": "database"}}
	web01  = &core.Target{ID: "t2", Name: "web01", Enabled: true, Tags: map[string]string{"env": "staging"}}
	alice  = &core.Identity{UserID: "u1", UserName: "alice", Groups: []string{"db-team"}, Roles: []string{"user"}, SourceIP: netip.MustParseAddr("203.0.113.9")}
	bob    = &core.Identity{UserID: "u2", UserName: "bob", Groups: []string{"web"}, Roles: []string{"user"}, SourceIP: netip.MustParseAddr("198.51.100.7")}
	monday = time.Date(2026, 11, 30, 9, 0, 0, 0, time.UTC) // Monday
)

func basePolicy() *core.Policy {
	return &core.Policy{
		Name: "db-team-prod", Priority: 10, Effect: core.EffectAllow, Enabled: true,
		Subjects:    core.Subjects{Groups: []string{"db-team"}},
		Targets:     core.TargetSelector{Tags: map[string]string{"env": "prod", "role": "database"}},
		Logins:      []string{"postgres", "$user"},
		Permissions: core.Permissions{Shell: true, Exec: true, SFTP: true, LocalForward: []string{"localhost:5432"}},
	}
}

func eval(t *testing.T, src *fakeSrc, id *core.Identity, tg *core.Target, login string, a core.Action, dest string, at time.Time) *core.Decision {
	t.Helper()
	e := New(src)
	d, err := e.Authorize(context.Background(), core.AccessQuery{Identity: id, Target: tg, Login: login, Action: a, ForwardDest: dest, Time: at})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestAllowBasics(t *testing.T) {
	src := &fakeSrc{pols: []*core.Policy{basePolicy()}}
	cases := []struct {
		name   string
		id     *core.Identity
		tg     *core.Target
		login  string
		action core.Action
		dest   string
		want   bool
	}{
		{"shell as postgres", alice, db01, "postgres", core.ActionShell, "", true},
		{"$user login", alice, db01, "alice", core.ActionShell, "", true},
		{"other login", alice, db01, "root", core.ActionShell, "", false},
		{"wrong group", bob, db01, "postgres", core.ActionShell, "", false},
		{"wrong target", alice, web01, "postgres", core.ActionShell, "", false},
		{"forward allowed", alice, db01, "postgres", core.ActionLocalForward, "localhost:5432", true},
		{"forward other port", alice, db01, "postgres", core.ActionLocalForward, "localhost:22", false},
		{"remote forward", alice, db01, "postgres", core.ActionRemoteForward, "", false},
		{"agent forward", alice, db01, "postgres", core.ActionAgentForward, "", false},
		{"x11 never", alice, db01, "postgres", core.ActionX11, "", false},
		{"connect", alice, db01, "postgres", core.ActionConnect, "", true},
		{"invalid login", alice, db01, "-oProxyCommand", core.ActionShell, "", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := eval(t, src, c.id, c.tg, c.login, c.action, c.dest, monday)
			if d.Allowed != c.want {
				t.Fatalf("allowed=%v want %v (reasons %v)", d.Allowed, c.want, d.Reasons)
			}
		})
	}
}

func TestDisabledTargetAndPolicy(t *testing.T) {
	p := basePolicy()
	src := &fakeSrc{pols: []*core.Policy{p}}
	off := *db01
	off.Enabled = false
	if eval(t, src, alice, &off, "postgres", core.ActionShell, "", monday).Allowed {
		t.Fatal("disabled target allowed")
	}
	p.Enabled = false
	if eval(t, src, alice, db01, "postgres", core.ActionShell, "", monday).Allowed {
		t.Fatal("disabled policy allowed")
	}
}

func TestDenyWins(t *testing.T) {
	deny := &core.Policy{Name: "no-alice", Priority: -100, Effect: core.EffectDeny, Enabled: true,
		Subjects: core.Subjects{Users: []string{"alice"}}, Targets: core.TargetSelector{Names: []string{"*"}}}
	src := &fakeSrc{pols: []*core.Policy{basePolicy(), deny}}
	d := eval(t, src, alice, db01, "postgres", core.ActionShell, "", monday)
	if d.Allowed || d.Policy != "no-alice" {
		t.Fatalf("deny should win regardless of priority: %+v", d)
	}
}

func TestDenyScopedToAction(t *testing.T) {
	deny := &core.Policy{Name: "no-sftp", Effect: core.EffectDeny, Enabled: true,
		Subjects: core.Subjects{Groups: []string{"db-team"}}, Targets: core.TargetSelector{Names: []string{"db01"}},
		Permissions: core.Permissions{SFTP: true}}
	src := &fakeSrc{pols: []*core.Policy{basePolicy(), deny}}
	if !eval(t, src, alice, db01, "postgres", core.ActionShell, "", monday).Allowed {
		t.Fatal("shell should stay allowed")
	}
	if !eval(t, src, alice, db01, "postgres", core.ActionConnect, "", monday).Allowed {
		t.Fatal("connect should stay allowed")
	}
	if eval(t, src, alice, db01, "postgres", core.ActionSFTP, "", monday).Allowed {
		t.Fatal("sftp should be denied")
	}
}

func TestPriorityDecidesNoUnion(t *testing.T) {
	low := basePolicy()
	low.Name, low.Priority = "low", 1
	low.Permissions = core.Permissions{Shell: true, SFTP: true}
	high := basePolicy()
	high.Name, high.Priority = "high", 50
	high.Permissions = core.Permissions{Shell: true}
	src := &fakeSrc{pols: []*core.Policy{low, high}}
	d := eval(t, src, alice, db01, "postgres", core.ActionSFTP, "", monday)
	if d.Allowed || d.Policy != "high" {
		t.Fatalf("highest priority rule must decide without union: %+v", d)
	}
}

func TestTimeWindows(t *testing.T) {
	p := basePolicy()
	p.Conditions.Time = &core.TimeWindows{TZ: "Europe/Berlin", Windows: []string{"Mon-Fri 07:00-20:00"}}
	src := &fakeSrc{pols: []*core.Policy{p}}
	in := time.Date(2026, 11, 30, 8, 0, 0, 0, time.UTC)    // Mon 09:00 Berlin
	out := time.Date(2026, 11, 30, 19, 30, 0, 0, time.UTC) // Mon 20:30 Berlin
	sat := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	d := eval(t, src, alice, db01, "postgres", core.ActionShell, "", in)
	if !d.Allowed {
		t.Fatalf("inside window denied: %v", d.Reasons)
	}
	if d.MaxSession != 11*time.Hour {
		t.Fatalf("max session should end with the window, got %v", d.MaxSession)
	}
	if eval(t, src, alice, db01, "postgres", core.ActionShell, "", out).Allowed {
		t.Fatal("outside window allowed")
	}
	if eval(t, src, alice, db01, "postgres", core.ActionShell, "", sat).Allowed {
		t.Fatal("saturday allowed")
	}
}

func TestOvernightWindow(t *testing.T) {
	tw := &core.TimeWindows{TZ: "UTC", Windows: []string{"Fri 22:00-06:00"}}
	fri23 := time.Date(2026, 12, 4, 23, 0, 0, 0, time.UTC)
	sat05 := time.Date(2026, 12, 5, 5, 0, 0, 0, time.UTC)
	sat07 := time.Date(2026, 12, 5, 7, 0, 0, 0, time.UTC)
	thu23 := time.Date(2026, 12, 3, 23, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		t    time.Time
		want bool
	}{{fri23, true}, {sat05, true}, {sat07, false}, {thu23, false}} {
		if ok, _ := inWindows(tw, c.t); ok != c.want {
			t.Errorf("%v: got %v want %v", c.t, ok, c.want)
		}
	}
}

func TestSourceCIDRs(t *testing.T) {
	p := basePolicy()
	p.Conditions.SourceCIDRs = []string{"203.0.113.0/24"}
	src := &fakeSrc{pols: []*core.Policy{p}}
	if !eval(t, src, alice, db01, "postgres", core.ActionShell, "", monday).Allowed {
		t.Fatal("source inside cidr denied")
	}
	other := *alice
	other.SourceIP = netip.MustParseAddr("192.0.2.1")
	if eval(t, src, &other, db01, "postgres", core.ActionShell, "", monday).Allowed {
		t.Fatal("source outside cidr allowed")
	}
	mapped := *alice
	mapped.SourceIP = netip.MustParseAddr("::ffff:203.0.113.9")
	if !eval(t, src, &mapped, db01, "postgres", core.ActionShell, "", monday).Allowed {
		t.Fatal("v4-mapped source not matched")
	}
}

func TestRequireMFA(t *testing.T) {
	p := basePolicy()
	p.Conditions.RequireACR = "mfa"
	src := &fakeSrc{pols: []*core.Policy{p}}
	d := eval(t, src, alice, db01, "postgres", core.ActionShell, "", monday)
	if d.Allowed || !d.NeedsMFA {
		t.Fatalf("expected NeedsMFA: %+v", d)
	}
	strong := *alice
	strong.AMR = []string{"pwd", "otp"}
	if !eval(t, src, &strong, db01, "postgres", core.ActionShell, "", monday).Allowed {
		t.Fatal("mfa identity denied")
	}
}

func TestRequireApproval(t *testing.T) {
	p := basePolicy()
	p.Conditions.RequireApproval = &core.ApprovalSpec{Approvers: core.Subjects{Groups: []string{"db-leads"}}, MaxDuration: core.Duration(4 * time.Hour)}
	src := &fakeSrc{pols: []*core.Policy{p}}
	d := eval(t, src, alice, db01, "postgres", core.ActionShell, "", monday)
	if d.Allowed || d.NeedsApproval == nil {
		t.Fatalf("expected NeedsApproval: %+v", d)
	}
	src.grants = []*core.Grant{{ID: "g1", UserID: "u1", TargetID: "t1", Login: "postgres", ValidFrom: monday.Add(-time.Hour), ValidUntil: monday.Add(time.Hour)}}
	d = eval(t, src, alice, db01, "postgres", core.ActionShell, "", monday)
	if !d.Allowed || d.GrantID != "g1" {
		t.Fatalf("grant not honoured: %+v", d)
	}
	if eval(t, src, alice, db01, "postgres", core.ActionShell, "", monday.Add(2*time.Hour)).Allowed {
		t.Fatal("expired grant honoured")
	}
	if eval(t, src, alice, db01, "alice", core.ActionShell, "", monday).Allowed {
		t.Fatal("grant for postgres must not cover login alice")
	}
}

func TestFallbackToLowerRuleWhenHardConditionFails(t *testing.T) {
	office := basePolicy()
	office.Name, office.Priority = "office", 50
	office.Conditions.SourceCIDRs = []string{"192.0.2.0/24"}
	anywhere := basePolicy()
	anywhere.Name, anywhere.Priority = "anywhere", 10
	anywhere.Permissions = core.Permissions{Shell: true}
	src := &fakeSrc{pols: []*core.Policy{office, anywhere}}
	d := eval(t, src, alice, db01, "postgres", core.ActionShell, "", monday)
	if !d.Allowed || d.Policy != "anywhere" {
		t.Fatalf("expected fallback to 'anywhere': %+v", d)
	}
}

func TestEmptySelectorsMatchNothing(t *testing.T) {
	p := basePolicy()
	p.Targets = core.TargetSelector{}
	src := &fakeSrc{pols: []*core.Policy{p}}
	if eval(t, src, alice, db01, "postgres", core.ActionShell, "", monday).Allowed {
		t.Fatal("empty target selector matched")
	}
	p = basePolicy()
	p.Subjects = core.Subjects{}
	src = &fakeSrc{pols: []*core.Policy{p}}
	if eval(t, src, alice, db01, "postgres", core.ActionShell, "", monday).Allowed {
		t.Fatal("empty subjects matched")
	}
}

func TestTicket(t *testing.T) {
	src := &fakeSrc{}
	e := New(src)
	tk := &core.Ticket{ID: "tk1", TargetID: "t1", Login: "deploy", ValidUntil: monday.Add(time.Hour)}
	anon := &core.Identity{UserName: "ticket:tk1", TicketID: "tk1"}
	d, _ := e.AuthorizeTicket(context.Background(), core.AccessQuery{Identity: anon, Target: db01, Login: "deploy", Action: core.ActionShell, Time: monday}, tk)
	if !d.Allowed {
		t.Fatalf("ticket denied: %v", d.Reasons)
	}
	d, _ = e.AuthorizeTicket(context.Background(), core.AccessQuery{Identity: anon, Target: db01, Login: "root", Action: core.ActionShell, Time: monday}, tk)
	if d.Allowed {
		t.Fatal("ticket allowed other login")
	}
	d, _ = e.AuthorizeTicket(context.Background(), core.AccessQuery{Identity: anon, Target: db01, Login: "deploy", Action: core.ActionLocalForward, ForwardDest: "x:1", Time: monday}, tk)
	if d.Allowed {
		t.Fatal("ticket allowed forwarding")
	}
	if _, err := e.Authorize(context.Background(), core.AccessQuery{Identity: anon, Target: db01, Login: "deploy", Action: core.ActionShell}); err == nil {
		t.Fatal("Authorize must refuse ticket identities")
	}
}

func TestLogins(t *testing.T) {
	src := &fakeSrc{pols: []*core.Policy{basePolicy()}}
	l, _ := New(src).Logins(context.Background(), alice, db01)
	if len(l) != 2 || l[0] != "postgres" || l[1] != "alice" {
		t.Fatalf("logins: %v", l)
	}
}

func TestValidate(t *testing.T) {
	if err := Validate(basePolicy()); err != nil {
		t.Fatal(err)
	}
	bad := basePolicy()
	bad.Conditions.Time = &core.TimeWindows{Windows: []string{"Funday 25:00-26:00"}}
	bad.Logins = []string{"root;rm"}
	if err := Validate(bad); err == nil {
		t.Fatal("invalid policy accepted")
	}
}

// M3: "$user" never expands to a reserved login (an IdP account named root must not get root).
func TestDollarUserReservedLogins(t *testing.T) {
	src := &fakeSrc{pols: []*core.Policy{basePolicy()}}
	root := &core.Identity{UserID: "u9", UserName: "root", Groups: []string{"db-team"}}
	admin := &core.Identity{UserID: "u8", UserName: "Admin", Groups: []string{"db-team"}}
	if d := eval(t, src, root, db01, "root", core.ActionShell, "", monday); d.Allowed {
		t.Fatal("$user expanded to root")
	}
	if d := eval(t, src, admin, db01, "Admin", core.ActionShell, "", monday); d.Allowed {
		t.Fatal("$user expanded to a reserved login (case-insensitive)")
	}
	if d := eval(t, src, root, db01, "postgres", core.ActionShell, "", monday); !d.Allowed {
		t.Fatal("explicit logins must still work")
	}
	e := New(src)
	if l, _ := e.Logins(context.Background(), root, db01); len(l) != 1 || l[0] != "postgres" {
		t.Fatalf("Logins lists a reserved $user login: %v", l)
	}
	e.ReservedLogins = []string{"svc"}
	if d, _ := e.Authorize(context.Background(), core.AccessQuery{Identity: root, Target: db01, Login: "root", Action: core.ActionShell, Time: monday}); !d.Allowed {
		t.Fatal("configured list replaces the default")
	}
	svc := &core.Identity{UserID: "u7", UserName: "svc", Groups: []string{"db-team"}}
	if d, _ := e.Authorize(context.Background(), core.AccessQuery{Identity: svc, Target: db01, Login: "svc", Action: core.ActionShell, Time: monday}); d.Allowed {
		t.Fatal("configured reserved login expanded")
	}
	// deny rules still match $user for reserved names
	deny := &core.Policy{Name: "no-self", Priority: 1, Effect: core.EffectDeny, Enabled: true, Subjects: core.Subjects{Groups: []string{"db-team"}}, Logins: []string{"$user"}}
	src.pols = append(src.pols, deny, &core.Policy{Name: "explicit-root", Priority: 5, Effect: core.EffectAllow, Enabled: true,
		Subjects: core.Subjects{Groups: []string{"db-team"}}, Logins: []string{"root"}, Permissions: core.Permissions{Shell: true}})
	if d := eval(t, src, root, db01, "root", core.ActionShell, "", monday); d.Allowed {
		t.Fatal("deny $user must match reserved names")
	}
}
