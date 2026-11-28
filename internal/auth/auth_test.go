package auth

import (
	"context"
	"errors"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"

	"github.com/devpatf/ferret/internal/audit"
	"github.com/devpatf/ferret/internal/config"
	"github.com/devpatf/ferret/internal/core"
	"github.com/devpatf/ferret/internal/secrets"
	"github.com/devpatf/ferret/internal/store"
)

func TestPasswordHash(t *testing.T) {
	h, err := HashPassword("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "$argon2id$v=19$m=65536,t=3,p=2$") {
		t.Fatalf("format %s", h)
	}
	if !VerifyPassword(h, "correct horse battery") || VerifyPassword(h, "correct horse batterY") {
		t.Fatal("verify")
	}
	for _, bad := range []string{"", "plain", "$argon2id$v=19$m=1,t=1,p=1$$", "$bcrypt$x$y$z$w"} {
		if VerifyPassword(bad, "") || VerifyPassword(bad, "plain") {
			t.Fatalf("malformed hash %q verified", bad)
		}
	}
	if CheckPasswordPolicy("short") == nil || CheckPasswordPolicy("twelve chars") != nil {
		t.Fatal("policy")
	}
}

func TestTOTPReplay(t *testing.T) {
	secret, url, err := NewTOTPKey("Ferret (ferret.example.com)", "alice")
	if err != nil || !strings.HasPrefix(url, "otpauth://totp/") {
		t.Fatal(err, url)
	}
	now := time.Unix(1_800_000_000, 0)
	code, _ := totp.GenerateCodeCustom(secret, now, totp.ValidateOpts{Period: 30, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1})
	step, ok := checkTOTP(secret, code, now, 0)
	if !ok || step != now.Unix()/30 {
		t.Fatal("valid code rejected")
	}
	if _, ok := checkTOTP(secret, code, now, step); ok {
		t.Fatal("replay accepted")
	}
	if _, ok := checkTOTP(secret, code, now.Add(29*time.Second), 0); !ok {
		t.Fatal("skew of one step must be tolerated")
	}
	if _, ok := checkTOTP(secret, code, now.Add(5*time.Minute), 0); ok {
		t.Fatal("old code accepted")
	}
	if _, ok := checkTOTP(secret, "12345", now, 0); ok {
		t.Fatal("short code")
	}
}

func TestLimiterAndLockout(t *testing.T) {
	now := time.Unix(0, 0)
	clock := func() time.Time { return now }
	l := NewLimiter(60, 3, clock)
	for i := 0; i < 3; i++ {
		if !l.Allow("k") {
			t.Fatal("burst")
		}
	}
	if l.Allow("k") {
		t.Fatal("limit")
	}
	now = now.Add(time.Second)
	if !l.Allow("k") || l.Allow("k") {
		t.Fatal("refill one per second")
	}
	lo := NewLockout(3, time.Minute, 10*time.Minute, clock)
	lo.Fail("u")
	lo.Fail("u")
	if locked, _ := lo.Locked("u"); locked {
		t.Fatal("locked too early")
	}
	if d := lo.Fail("u"); d != time.Minute {
		t.Fatalf("first lock %s", d)
	}
	if d := lo.Fail("u"); d != 2*time.Minute {
		t.Fatalf("progressive %s", d)
	}
	for i := 0; i < 10; i++ {
		lo.Fail("u")
	}
	if _, d := lo.Locked("u"); d != 10*time.Minute {
		t.Fatalf("cap %s", d)
	}
	lo.Reset("u")
	if locked, _ := lo.Locked("u"); locked {
		t.Fatal("reset")
	}
}

func TestMapClaims(t *testing.T) {
	pc := &config.OIDCProvider{ID: "corp", UsernameClaim: "preferred_username", GroupsClaim: "realm_access.roles",
		GroupMap: map[string]string{"/db": "db-team", "/ops": "ops"}, RoleMap: map[string]string{"/admins": "admin"}, AllowedGroups: []string{"/db", "/admins"}}
	m := MapClaims(pc, map[string]any{"preferred_username": "alice", "realm_access": map[string]any{"roles": []any{"/db", "/admins", "/other"}}})
	if !m.Allowed || m.Username != "alice" || strings.Join(m.Groups, ",") != "db-team" || strings.Join(m.Roles, ",") != "admin" {
		t.Fatalf("%+v", m)
	}
	m = MapClaims(pc, map[string]any{"preferred_username": "bob", "realm_access": map[string]any{"roles": []any{"/ops"}}})
	if m.Allowed {
		t.Fatal("allowed_groups ignored")
	}
	m = MapClaims(&config.OIDCProvider{UsernameClaim: "preferred_username", GroupsClaim: "groups"}, map[string]any{"email": "carol@example.com", "email_verified": true, "groups": "a, b"})
	if m.Username != "carol" || strings.Join(m.Groups, ",") != "a,b" {
		t.Fatalf("fallbacks: %+v", m)
	}
	// M3: an unverified address never names the account
	for _, v := range []any{false, "false", nil} {
		m = MapClaims(&config.OIDCProvider{UsernameClaim: "preferred_username"}, map[string]any{"email": "alice@evil.example", "email_verified": v})
		if m.Username != "" || m.Allowed {
			t.Fatalf("username from unverified email (%v): %+v", v, m)
		}
	}
	m = MapClaims(&config.OIDCProvider{UsernameClaim: "preferred_username"}, map[string]any{"preferred_username": "../../root"})
	if m.Allowed {
		t.Fatal("unsafe username accepted")
	}
}

type testEnv struct {
	s   *Service
	st  *store.Store
	aud *audit.Memory
}

func newEnv(t *testing.T) *testEnv {
	t.Helper()
	st, err := store.OpenState(context.Background(), filepath.Join(t.TempDir(), "ferret.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	box, _ := secrets.New(make([]byte, 32))
	aud := &audit.Memory{}
	s, err := New(Options{Config: &config.Config{PublicURL: "https://ferret.example.com"}, Store: st, Box: box, Audit: aud})
	if err != nil {
		t.Fatal(err)
	}
	return &testEnv{s: s, st: st, aud: aud}
}

func TestApprovalsCancelAndAuditFailClosed(t *testing.T) {
	e := newEnv(t)
	a := NewApprovals(e.s)
	ctx := context.Background()
	la, err := a.Begin(ctx, core.LoginApprovalRequest{Purpose: core.ApprovalLogin, SourceIP: "203.0.113.9", TargetName: "db01", Login: "root"})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	var werr error
	go func() { defer wg.Done(); _, werr = a.Wait(ctx, la.ID) }()
	time.Sleep(10 * time.Millisecond)
	a.Cancel(la.ID)
	wg.Wait()
	if !errors.Is(werr, ErrApprovalCanceled) {
		t.Fatalf("cancel: %v", werr)
	}
	if _, err := a.Begin(ctx, core.LoginApprovalRequest{Purpose: core.ApprovalConfirm, SourceIP: "203.0.113.9"}); err == nil {
		t.Fatal("confirm without user")
	}
	if NormalizeCode(" k7qm 2xrd ") != "K7QM-2XRD" {
		t.Fatal(NormalizeCode(" k7qm 2xrd "))
	}
	e.aud.Fail = errors.New("audit down")
	if _, err := a.Begin(ctx, core.LoginApprovalRequest{Purpose: core.ApprovalLogin, SourceIP: "203.0.113.8"}); err == nil {
		t.Fatal("approval created without audit")
	}
	e.aud.Fail = nil
	_ = e.st.SetSetting(ctx, "security.browser_login", false)
	if _, err := a.Begin(ctx, core.LoginApprovalRequest{Purpose: core.ApprovalLogin, SourceIP: "203.0.113.7"}); !errors.Is(err, ErrBrowserLoginDisabled) {
		t.Fatalf("browser login disabled: %v", err)
	}
}

func TestLoginAuditFailClosed(t *testing.T) {
	e := newEnv(t)
	h, _ := HashPassword("correct horse battery")
	_ = e.st.CreateUser(context.Background(), &core.User{Name: "bob", PasswordHash: h})
	e.aud.Fail = errors.New("audit down")
	if _, err := e.s.Login(context.Background(), "bob", "correct horse battery", mustAddr("203.0.113.9"), "test"); err == nil {
		t.Fatal("login without audit")
	}
}

func mustAddr(s string) netip.Addr { return netip.MustParseAddr(s) }
