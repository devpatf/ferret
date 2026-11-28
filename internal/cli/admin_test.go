package cli

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/devpatf/ferret/internal/audit"
	"github.com/devpatf/ferret/internal/auth"
	"github.com/devpatf/ferret/internal/config"
	"github.com/devpatf/ferret/internal/core"
	"github.com/devpatf/ferret/internal/store"
)

func adminConfig(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	key := filepath.Join(dir, "master.key")
	if err := writeMasterKey(key); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(dir, "ferret.yaml")
	body := "public_url: https://ferret.example.com\ndata_dir: " + dir + "\nmaster_key_file: " + key + "\n"
	if err := os.WriteFile(cfg, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return cfg
}

func runCLI(t *testing.T, stdin string, args ...string) (string, error) {
	t.Helper()
	root := NewRoot()
	var out, errOut bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&errOut)
	root.SetIn(strings.NewReader(stdin))
	root.SetArgs(args)
	err := root.Execute()
	return out.String() + errOut.String(), err
}

func openTestStore(t *testing.T, cfgPath string) *store.Store {
	t.Helper()
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.OpenState(context.Background(), cfg.Path("ferret.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

func TestAdminInit(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "k", "master.key")
	out, err := runCLI(t, "", "admin", "init", "--master-key-file", key, "--data-dir", "/var/lib/ferret")
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(key)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("key mode: %v %v", fi, err)
	}
	if !strings.Contains(out, "public_url: https://ferret.example.com") || !strings.Contains(out, "master_key_file: "+key) {
		t.Fatalf("skeleton:\n%s", out)
	}
	if _, err := runCLI(t, "", "admin", "init", "--master-key-file", key); err == nil {
		t.Fatal("overwrote existing master key")
	}
}

func TestAdminUserRequiresAudit(t *testing.T) {
	cfg := adminConfig(t)
	AdminAuditHook = nil
	if _, err := runCLI(t, "", "admin", "user", "create", "alice", "-c", cfg); err == nil || !strings.Contains(err.Error(), "--unaudited") {
		t.Fatalf("expected refusal, got %v", err)
	}
}

func TestAdminUserUnaudited(t *testing.T) {
	cfg := adminConfig(t)
	AdminAuditHook = nil
	out, err := runCLI(t, "correct horse battery staple\n", "admin", "user", "create", "alice", "-c", cfg, "--unaudited", "--admin", "--password-stdin", "--email", "alice@example.com")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !strings.Contains(out, "NOT audited") || strings.Contains(out, "Initial password") {
		t.Fatalf("output: %s", out)
	}
	st := openTestStore(t, cfg)
	ctx := context.Background()
	u, err := st.GetUserByName(ctx, "alice")
	if err != nil || u.Source != core.SourceLocal || !auth.VerifyPassword(u.PasswordHash, "correct horse battery staple") {
		t.Fatalf("user %+v %v", u, err)
	}
	roles, _ := st.UserRoles(ctx, u.ID)
	if strings.Join(roles, ",") != "admin,user" {
		t.Fatalf("roles %v", roles)
	}
	if _, err := runCLI(t, "short\n", "admin", "user", "create", "bob", "-c", cfg, "--unaudited", "--password-stdin"); !errors.Is(err, auth.ErrWeakPassword) {
		t.Fatalf("weak password: %v", err)
	}
	out, err = runCLI(t, "", "admin", "user", "create", "bob", "-c", cfg, "--unaudited")
	if err != nil || !strings.Contains(out, "Initial password (shown once): ") {
		t.Fatalf("generated password: %v %s", err, out)
	}
	if _, err := runCLI(t, "", "admin", "user", "role", "bob", "add", "auditor", "-c", cfg, "--unaudited"); err != nil {
		t.Fatal(err)
	}
	if _, err := runCLI(t, "", "admin", "user", "role", "bob", "add", "wizard", "-c", cfg, "--unaudited"); err == nil {
		t.Fatal("unknown role accepted")
	}
	// admin and auditor are mutually exclusive (H2)
	if _, err := runCLI(t, "", "admin", "user", "role", "bob", "add", "admin", "-c", cfg, "--unaudited"); !errors.Is(err, errStaffExclusive) {
		t.Fatalf("auditor became admin as well: %v", err)
	}
	if _, err := runCLI(t, "", "admin", "user", "create", "carol", "-c", cfg, "--unaudited", "--admin", "--auditor"); !errors.Is(err, errStaffExclusive) {
		t.Fatalf("admin+auditor created: %v", err)
	}
	bob, _ := st.GetUserByName(ctx, "bob")
	roles, _ = st.UserRoles(ctx, bob.ID)
	if strings.Join(roles, ",") != "auditor,user" {
		t.Fatalf("bob roles %v", roles)
	}
	if _, err := runCLI(t, "", "admin", "user", "role", "bob", "remove", "auditor", "-c", cfg, "--unaudited"); err != nil {
		t.Fatal(err)
	}
	roles, _ = st.UserRoles(ctx, bob.ID)
	if strings.Join(roles, ",") != "user" {
		t.Fatalf("bob roles after remove %v", roles)
	}
	// disable logs out and revokes tokens
	if err := st.CreateAPIToken(ctx, &store.APIToken{UserID: bob.ID, Name: "t", Hash: "h1"}); err != nil {
		t.Fatal(err)
	}
	if _, err := runCLI(t, "", "admin", "user", "disable", "bob", "-c", cfg, "--unaudited"); err != nil {
		t.Fatal(err)
	}
	bob, _ = st.GetUserByName(ctx, "bob")
	toks, _ := st.ListAPITokens(ctx, bob.ID)
	if bob.Status != core.UserDisabled || len(toks) != 0 {
		t.Fatalf("disable: %+v tokens=%d", bob, len(toks))
	}
	if _, err := runCLI(t, "", "admin", "user", "disable", "bob", "-c", cfg, "--unaudited"); err == nil {
		t.Fatal("double disable accepted")
	}
}

func TestAdminUserAuditedAndBreakGlassLimit(t *testing.T) {
	cfg := adminConfig(t)
	mem := &audit.Memory{}
	closed := 0
	AdminAuditHook = func(context.Context, *config.Config, *store.Store) (audit.Emitter, func() error, error) {
		return mem, func() error { closed++; return nil }, nil
	}
	t.Cleanup(func() { AdminAuditHook = nil })
	for _, n := range []string{"alice", "bob"} {
		if _, err := runCLI(t, "", "admin", "user", "create", n, "-c", cfg, "--breakglass"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := runCLI(t, "", "admin", "user", "create", "carol", "-c", cfg, "--breakglass"); err == nil || !strings.Contains(err.Error(), "break-glass") {
		t.Fatalf("third break-glass account: %v", err)
	}
	if got := strings.Join(mem.Types(), ","); got != "user.changed,user.changed" {
		t.Fatalf("events %s", got)
	}
	if e := mem.Events[0]; e.Severity != audit.SevHigh || e.Actor.Kind != audit.ActorSystem || e.Subject.Name != "alice" || e.Data["break_glass"] != true {
		t.Fatalf("event %+v", e)
	}
	if closed != 3 {
		t.Fatalf("audit hook closed %d times", closed)
	}
	// fail-closed: an audit failure prevents the change
	mem.Fail = errors.New("disk full")
	if _, err := runCLI(t, "", "admin", "user", "role", "alice", "add", "admin", "-c", cfg); err == nil {
		t.Fatal("change applied despite audit failure")
	}
	st := openTestStore(t, cfg)
	u, _ := st.GetUserByName(context.Background(), "alice")
	roles, _ := st.UserRoles(context.Background(), u.ID)
	if strings.Join(roles, ",") != "user" {
		t.Fatalf("roles changed without audit: %v", roles)
	}
}
