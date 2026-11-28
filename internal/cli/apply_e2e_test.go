package cli

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/devpatf/ferret/internal/api"
	"github.com/devpatf/ferret/internal/audit"
	"github.com/devpatf/ferret/internal/auth"
	"github.com/devpatf/ferret/internal/config"
	"github.com/devpatf/ferret/internal/core"
	"github.com/devpatf/ferret/internal/ids"
	"github.com/devpatf/ferret/internal/secrets"
	"github.com/devpatf/ferret/internal/store"
)

// e2eAudit is a minimal api.AuditLog.
type e2eAuditAdapter struct{ audit.Memory }

func (*e2eAuditAdapter) DeliveryHealthy() bool { return true }
func (*e2eAuditAdapter) Subscribe() (<-chan audit.Event, func()) {
	return make(chan audit.Event), func() {}
}
func (*e2eAuditAdapter) Get(context.Context, int64) (*audit.Event, error) {
	return nil, store.ErrNotFound
}
func (*e2eAuditAdapter) Query(context.Context, api.AuditFilter) ([]audit.Event, string, error) {
	return nil, "", nil
}
func (*e2eAuditAdapter) Status(context.Context) (any, error)       { return nil, nil }
func (*e2eAuditAdapter) Verify(context.Context, bool) (any, error) { return nil, nil }
func (*e2eAuditAdapter) Checkpoints(context.Context, string, int) ([]api.Checkpoint, string, error) {
	return nil, "", nil
}
func (*e2eAuditAdapter) Export(context.Context, api.ExportOptions, io.Writer) error {
	return nil
}
func (*e2eAuditAdapter) Sinks(context.Context) (any, error)                     { return nil, nil }
func (*e2eAuditAdapter) ConfigureSinks(context.Context, []api.SinkConfig) error { return nil }

func (a *e2eAuditAdapter) count(typ string) int {
	n := 0
	for _, t := range a.Types() {
		if t == typ {
			n++
		}
	}
	return n
}

// TestApplyAgainstRealAPI runs `ferret apply` against the real API handler.
func TestApplyAgainstRealAPI(t *testing.T) {
	ctx := context.Background()
	st, err := store.OpenState(ctx, filepath.Join(t.TempDir(), "ferret.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	for _, n := range []string{"alice", "bob"} {
		_ = st.CreateUser(ctx, &core.User{Name: n})
	}
	admin := &core.User{Name: "carol"}
	_ = st.CreateUser(ctx, admin)
	_ = st.BindRole(ctx, core.RoleAdmin, "user", admin.ID)
	secret := api.TokenPrefix + ids.Secret(32)
	exp := time.Now().Add(time.Hour)
	_ = st.CreateAPIToken(ctx, &store.APIToken{UserID: admin.ID, Name: "apply", Hash: ids.HashSecret(secret),
		Scopes: []string{"read", "targets:write", "policies:write", "users:write"}, ExpiresAt: &exp})

	cfg := &config.Config{PublicURL: "https://ferret.example.com", JumpSuffix: ".ferret", Listen: config.Listen{SSH: ":2222"}}
	box, _ := secrets.New(make([]byte, 32))
	aud := &e2eAuditAdapter{}
	as, err := auth.New(auth.Options{Config: cfg, Store: st, Box: box, Audit: aud})
	if err != nil {
		t.Fatal(err)
	}
	srv, err := api.New(api.Options{Config: cfg, Store: st, Box: box, Auth: as, Audit: aud})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv)
	defer ts.Close()

	t.Setenv("FERRET_CONFIG_DIR", t.TempDir())
	t.Setenv("FERRET_SERVER", ts.URL)
	t.Setenv("FERRET_TOKEN", secret)
	dir := t.TempDir()
	writeTestFile(t, filepath.Join(dir, "all.yaml"), applyYAML)

	run := func(args ...string) string {
		t.Helper()
		var out bytes.Buffer
		root := NewRoot()
		root.SetOut(&out)
		root.SetErr(&out)
		root.SetArgs(args)
		if err := root.ExecuteContext(ctx); err != nil {
			t.Fatalf("ferret %v: %v\n%s", args, err, out.String())
		}
		return out.String()
	}
	out := run("apply", "-f", dir, "--dry-run")
	if !strings.Contains(out, "db01") {
		t.Fatalf("dry run: %s", out)
	}
	if ts, _ := st.ListTargets(ctx); len(ts) != 0 {
		t.Fatal("dry run changed state")
	}
	run("apply", "-f", dir)
	tg, err := st.GetTargetByName(ctx, "db01")
	if err != nil || tg.ManagedBy != core.ManagedByFile {
		t.Fatalf("target: %+v %v", tg, err)
	}
	g, err := st.GetGroupByName(ctx, "db-team")
	if err != nil {
		t.Fatal(err)
	}
	if mb, _ := st.GroupManagedBy(ctx, g.ID); mb != core.ManagedByFile {
		t.Fatalf("group managed_by %q", mb)
	}
	if m, _ := st.GroupMembers(ctx, g.ID); len(m) != 2 {
		t.Fatalf("members %v", m)
	}
	if p, err := st.GetPolicyByName(ctx, "db-team-prod"); err != nil || p.ManagedBy != core.ManagedByFile {
		t.Fatalf("policy %+v %v", p, err)
	}
	// idempotent
	out = run("apply", "-f", dir, "--dry-run")
	if strings.Contains(out, "+ ") || strings.Contains(out, "~ ") {
		t.Fatalf("second plan not empty: %s", out)
	}
	// prune removes what is no longer declared
	writeTestFile(t, filepath.Join(dir, "all.yaml"), strings.SplitN(applyYAML, "---", 2)[0])
	run("apply", "-f", dir, "--prune")
	if _, err := st.GetTargetByName(ctx, "cobalt"); err == nil {
		t.Fatal("cobalt not pruned")
	}
	if _, err := st.GetPolicyByName(ctx, "db-team-prod"); err == nil {
		t.Fatal("policy not pruned")
	}
	if aud.count(audit.TTargetChanged) < 3 {
		t.Fatalf("events %v", aud.Types())
	}
	_ = http.StatusOK
}

func writeTestFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}
