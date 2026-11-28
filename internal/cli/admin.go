package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/devpatf/ferret/internal/audit"
	"github.com/devpatf/ferret/internal/auth"
	"github.com/devpatf/ferret/internal/config"
	"github.com/devpatf/ferret/internal/core"
	"github.com/devpatf/ferret/internal/ids"
	"github.com/devpatf/ferret/internal/secrets"
	"github.com/devpatf/ferret/internal/store"
)

// AdminAuditHook opens the audit log for `ferret admin` commands that change the local database.
// The integration layer (internal/cli/server.go) sets it; the returned func closes the log. While
// it is nil those commands refuse to run unless --unaudited is given.
var AdminAuditHook func(ctx context.Context, cfg *config.Config, st *store.Store) (audit.Emitter, func() error, error)

// MaxBreakGlass is the maximum number of break-glass accounts (spec §4.1).
const MaxBreakGlass = 2

func init() {
	register(func(root *cobra.Command) {
		admin := &cobra.Command{Use: "admin", Short: "Local administration (bootstrap, break-glass)"}
		admin.AddCommand(adminInitCmd(), adminUserCmd())
		root.AddCommand(admin)
	})
}

// ---------- ferret admin init ----------

func adminInitCmd() *cobra.Command {
	var keyFile, dataDir, publicURL string
	cmd := &cobra.Command{
		Use:   "init",
		Short: "Generate a master key file and print a ferret.yaml skeleton",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := writeMasterKey(keyFile); err != nil {
				return err
			}
			abs, _ := filepath.Abs(keyFile)
			fmt.Fprintf(cmd.ErrOrStderr(), "Wrote master key to %s (mode 0600). Back it up offline: without it encrypted secrets are lost.\n\n", abs)
			fmt.Fprint(cmd.OutOrStdout(), configSkeleton(abs, dataDir, publicURL))
			return nil
		},
	}
	cmd.Flags().StringVar(&keyFile, "master-key-file", "ferret-master.key", "where to write the new master key")
	cmd.Flags().StringVar(&dataDir, "data-dir", "/var/lib/ferret", "data directory for the config skeleton")
	cmd.Flags().StringVar(&publicURL, "public-url", "https://ferret.example.com", "public URL for the config skeleton")
	return cmd
}

func writeMasterKey(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, os.ErrExist) {
		return fmt.Errorf("%s already exists; refusing to overwrite a master key", path)
	}
	if err != nil {
		return err
	}
	if _, err := io.WriteString(f, secrets.GenerateKey()+"\n"); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func configSkeleton(keyFile, dataDir, publicURL string) string {
	return fmt.Sprintf(`# ferret.yaml – bootstrap settings only; everything else lives in the database.
listen:
  ssh: ":2222"
  http: ":8080"
  proxy_protocol: false
  trusted_proxies: []          # e.g. ["192.0.2.10/32"] when behind a reverse proxy
public_url: %s
data_dir: %s
master_key_file: %s
jump_suffix: .ferret
# oidc:
#   - id: corp
#     name: Corporate SSO
#     issuer: https://idp.example.com
#     client_id: ferret
#     client_secret_file: /run/secrets/oidc_corp
#     groups_claim: groups
#     role_map: { ferret-admins: admin, ferret-auditors: auditor }
log:
  level: info
  format: json
`, publicURL, dataDir, keyFile)
}

// ---------- ferret admin user ----------

type adminEnv struct {
	cfg   *config.Config
	st    *store.Store
	em    audit.Emitter
	close func() error
}

func openAdminEnv(ctx context.Context, cfgPath string, unaudited bool, errOut io.Writer) (*adminEnv, error) {
	if _, err := os.Stat(cfgPath); errors.Is(err, os.ErrNotExist) && os.Getenv("FERRET_PUBLIC_URL") != "" {
		cfgPath = "" // container without a config file: FERRET_* environment only
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return nil, err
	}
	st, err := store.OpenState(ctx, cfg.Path("ferret.db"))
	if err != nil {
		return nil, err
	}
	env := &adminEnv{cfg: cfg, st: st, close: func() error { return nil }}
	switch {
	case AdminAuditHook != nil:
		em, closeFn, err := AdminAuditHook(ctx, cfg, st)
		if err != nil {
			st.Close()
			return nil, fmt.Errorf("open audit log: %w", err)
		}
		env.em, env.close = em, closeFn
	case unaudited:
		fmt.Fprintln(errOut, "WARNING: audit log unavailable; this change is NOT audited (--unaudited).")
	default:
		st.Close()
		return nil, errors.New("audit log unavailable in this build; refusing to change the database (use --unaudited to override)")
	}
	return env, nil
}

func (e *adminEnv) Close() {
	if e.close != nil {
		_ = e.close()
	}
	_ = e.st.Close()
}

// emit records an event before the change takes effect (fail-closed).
func (e *adminEnv) emit(ctx context.Context, typ, sev string, u *core.User, data map[string]any) error {
	if e.em == nil {
		return nil
	}
	_, err := e.em.Emit(ctx, audit.Event{
		Type: typ, Severity: sev,
		Actor:   audit.Actor{Kind: audit.ActorSystem, Name: "ferret admin"},
		Subject: &audit.Subject{Kind: "user", ID: u.ID, Name: u.Name},
		Outcome: audit.OutcomeSuccess, Data: data,
	})
	if err != nil {
		return fmt.Errorf("audit: %w (change not applied)", err)
	}
	return nil
}

func adminUserCmd() *cobra.Command {
	var cfgPath string
	var unaudited bool
	user := &cobra.Command{Use: "user", Short: "Manage users in the local database (break-glass, bootstrap)"}
	user.PersistentFlags().StringVarP(&cfgPath, "config", "c", envOr("FERRET_CONFIG", "ferret.yaml"), "path to ferret.yaml")
	user.PersistentFlags().BoolVar(&unaudited, "unaudited", false, "allow changes without an audit log (not recommended)")

	var asAdmin, asAuditor, breakGlass, pwStdin bool
	var email string
	create := &cobra.Command{
		Use:   "create <name>",
		Short: "Create a local user",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			pw := ""
			if pwStdin {
				line, err := bufio.NewReader(cmd.InOrStdin()).ReadString('\n')
				if err != nil && !errors.Is(err, io.EOF) {
					return err
				}
				pw = strings.TrimRight(line, "\r\n")
			}
			ctx := cmd.Context()
			env, err := openAdminEnv(ctx, cfgPath, unaudited, cmd.ErrOrStderr())
			if err != nil {
				return err
			}
			defer env.Close()
			var roles []string
			if asAdmin {
				roles = append(roles, core.RoleAdmin)
			}
			if asAuditor {
				roles = append(roles, core.RoleAuditor)
			}
			generated, err := adminCreateUser(ctx, env, args[0], email, pw, breakGlass, roles)
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Created user %s.\n", args[0])
			if generated != "" {
				fmt.Fprintf(cmd.OutOrStdout(), "Initial password (shown once): %s\n", generated)
			}
			if asAdmin || asAuditor {
				fmt.Fprintln(cmd.OutOrStdout(), "Administrators and auditors must enroll TOTP or a passkey at their first web login.")
			}
			return nil
		},
	}
	create.Flags().BoolVar(&asAdmin, "admin", false, "grant the admin role")
	create.Flags().BoolVar(&asAuditor, "auditor", false, "grant the auditor role")
	create.Flags().BoolVar(&breakGlass, "breakglass", false, "mark as break-glass account (local login in SSO-only mode)")
	create.Flags().StringVar(&email, "email", "", "e-mail address")
	create.Flags().BoolVar(&pwStdin, "password-stdin", false, "read the password from stdin (else one is generated)")

	disable := &cobra.Command{
		Use:   "disable <name>",
		Short: "Disable a user (logs out web sessions, deletes API tokens, revokes certificates)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			env, err := openAdminEnv(ctx, cfgPath, unaudited, cmd.ErrOrStderr())
			if err != nil {
				return err
			}
			defer env.Close()
			if err := adminDisableUser(ctx, env, args[0]); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Disabled user %s. Running SSH sessions end when the server notices (restart or disable via the UI to terminate them immediately).\n", args[0])
			return nil
		},
	}

	role := &cobra.Command{
		Use:   "role <name> add|remove <role>",
		Short: "Add or remove a role binding",
		Args:  cobra.ExactArgs(3),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			env, err := openAdminEnv(ctx, cfgPath, unaudited, cmd.ErrOrStderr())
			if err != nil {
				return err
			}
			defer env.Close()
			if err := adminRole(ctx, env, args[0], args[1], args[2]); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Role %s %sed for %s.\n", args[2], strings.TrimSuffix(args[1], "e"), args[0])
			return nil
		},
	}
	user.AddCommand(create, disable, role)
	return user
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func validUserName(n string) bool {
	if len(n) == 0 || len(n) > 64 {
		return false
	}
	for i, r := range n {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '_':
		case (r == '-' || r == '.') && i > 0:
		default:
			return false
		}
	}
	return true
}

// adminCreateUser creates a local user; it returns the generated password if pw was empty.
func adminCreateUser(ctx context.Context, env *adminEnv, name, email, pw string, breakGlass bool, roles []string) (string, error) {
	if !validUserName(name) {
		return "", fmt.Errorf("invalid user name %q", name)
	}
	if _, err := env.st.GetUserByName(ctx, name); err == nil {
		return "", fmt.Errorf("user %q already exists", name)
	} else if !errors.Is(err, store.ErrNotFound) {
		return "", err
	}
	if containsStr(roles, core.RoleAdmin) && containsStr(roles, core.RoleAuditor) {
		return "", errStaffExclusive
	}
	generated := ""
	if pw == "" {
		pw = ids.Secret(15)
		generated = pw
	}
	if err := auth.CheckPasswordPolicy(pw); err != nil {
		return "", err
	}
	if breakGlass {
		n, err := env.st.CountBreakGlass(ctx)
		if err != nil {
			return "", err
		}
		if n >= MaxBreakGlass {
			return "", fmt.Errorf("there are already %d break-glass accounts (maximum %d)", n, MaxBreakGlass)
		}
	}
	hash, err := auth.HashPassword(pw)
	if err != nil {
		return "", err
	}
	u := &core.User{ID: ids.New(ids.User), Name: name, Email: email, Source: core.SourceLocal, PasswordHash: hash, BreakGlass: breakGlass}
	sev := audit.SevNotice
	if breakGlass || containsStr(roles, core.RoleAdmin) {
		sev = audit.SevHigh
	}
	allRoles := append([]string{core.RoleUser}, roles...)
	if err := env.emit(ctx, audit.TUserChanged, sev, u, map[string]any{
		"action": "create", "source": core.SourceLocal, "break_glass": breakGlass, "roles": allRoles, "via": "cli",
	}); err != nil {
		return "", err
	}
	if err := env.st.CreateUser(ctx, u); err != nil {
		return "", err
	}
	for _, r := range allRoles {
		if err := env.st.BindRole(ctx, r, "user", u.ID); err != nil {
			return "", err
		}
	}
	return generated, nil
}

func adminDisableUser(ctx context.Context, env *adminEnv, name string) error {
	u, err := env.st.GetUserByName(ctx, name)
	if err != nil {
		return fmt.Errorf("user %q: %w", name, err)
	}
	if u.Status == core.UserDisabled {
		return fmt.Errorf("user %q is already disabled", name)
	}
	if err := env.emit(ctx, audit.TUserChanged, audit.SevHigh, u, map[string]any{
		"action": "disable", "before": map[string]any{"status": u.Status}, "after": map[string]any{"status": core.UserDisabled}, "via": "cli",
	}); err != nil {
		return err
	}
	u.Status = core.UserDisabled
	if err := env.st.UpdateUser(ctx, u); err != nil {
		return err
	}
	if _, err := env.st.DeleteUserWebSessions(ctx, u.ID); err != nil {
		return err
	}
	if err := env.st.DeleteUserAPITokens(ctx, u.ID); err != nil {
		return err
	}
	_, err = env.st.RevokeUserCerts(ctx, u.ID)
	return err
}

func adminRole(ctx context.Context, env *adminEnv, name, op, role string) error {
	if op != "add" && op != "remove" {
		return fmt.Errorf("expected add or remove, got %q", op)
	}
	u, err := env.st.GetUserByName(ctx, name)
	if err != nil {
		return fmt.Errorf("user %q: %w", name, err)
	}
	roles, err := env.st.ListRoles(ctx)
	if err != nil {
		return err
	}
	if !containsStr(roles, role) {
		return fmt.Errorf("unknown role %q (known: %s)", role, strings.Join(roles, ", "))
	}
	sev := audit.SevNotice
	if role == core.RoleAdmin || role == core.RoleAuditor {
		sev = audit.SevHigh
		if op == "add" {
			cur, err := env.st.UserRoles(ctx, u.ID)
			if err != nil {
				return err
			}
			other := core.RoleAuditor
			if role == core.RoleAuditor {
				other = core.RoleAdmin
			}
			if containsStr(cur, other) {
				return errStaffExclusive
			}
		}
	}
	if err := env.emit(ctx, audit.TRoleChanged, sev, u, map[string]any{"action": op, "role": role, "via": "cli"}); err != nil {
		return err
	}
	if op == "add" {
		return env.st.BindRole(ctx, role, "user", u.ID)
	}
	return env.st.UnbindRole(ctx, role, "user", u.ID)
}

var errStaffExclusive = errors.New("the roles admin and auditor are mutually exclusive")

func containsStr(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}
