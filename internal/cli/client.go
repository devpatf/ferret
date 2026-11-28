package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/crypto/ssh"

	"github.com/devpatf/ferret/internal/core"
)

func init() {
	register(func(root *cobra.Command) {
		root.AddCommand(lsCmd(), sshCmd(), configCmd(), requestCmd(), policyCmd())
	})
}

// ---------- ferret ls ----------

type myTarget struct {
	Target struct {
		ID          string            `json:"id"`
		Name        string            `json:"name"`
		Description string            `json:"description"`
		Tags        map[string]string `json:"tags"`
	} `json:"target"`
	Logins      []string   `json:"logins"`
	Access      string     `json:"access"`
	Policy      string     `json:"policy"`
	SSHCommand  string     `json:"ssh_command"`
	JumpCommand string     `json:"jump_command"`
	GrantUntil  *time.Time `json:"grant_until,omitempty"`
}

func lsCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "ls",
		Short: "List the targets you can reach",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, _, err := newAPIClient(true)
			if err != nil {
				return err
			}
			items, err := list[myTarget](cmd.Context(), c, "/api/v1/my/targets")
			if err != nil {
				return err
			}
			printTargets(cmd.OutOrStdout(), items)
			return nil
		},
	}
}

func printTargets(w io.Writer, items []myTarget) {
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "TARGET\tLOGINS\tACCESS\tCOMMAND")
	for _, t := range items {
		access := t.Access
		if t.GrantUntil != nil {
			access += " (until " + t.GrantUntil.Local().Format("15:04") + ")"
		}
		command := t.JumpCommand
		if command == "" {
			command = t.SSHCommand
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", t.Target.Name, strings.Join(t.Logins, ","), access, command)
	}
	tw.Flush()
}

// ---------- ferret ssh ----------

func sshCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "ssh <login@target> [-- ssh args…]",
		Short: "Connect to a target through Ferret (renews the certificate if needed)",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			p, err := paths()
			if err != nil {
				return err
			}
			cfg, err := loadClientConfig()
			if err != nil {
				return err
			}
			if cfg.SSHHost == "" {
				return errors.New("not logged in: run `ferret login <url>`")
			}
			if err := ensureCert(cmd.Context(), p, time.Now()); err != nil {
				return err
			}
			argv, err := sshArgv(p, cfg, args[0], args[1:])
			if err != nil {
				return err
			}
			bin, err := exec.LookPath("ssh")
			if err != nil {
				return err
			}
			return syscall.Exec(bin, argv, os.Environ())
		},
	}
}

// sshArgv builds the ssh command line for `ferret ssh login@target`.
func sshArgv(p clientPaths, cfg *clientConfig, dest string, extra []string) ([]string, error) {
	login, target, ok := strings.Cut(dest, "@")
	if !ok || login == "" || target == "" || strings.Contains(target, "@") {
		return nil, fmt.Errorf("expected <login>@<target>, got %q", dest)
	}
	for _, s := range []string{login, target} {
		if strings.HasPrefix(s, "-") || strings.ContainsAny(s, " \t\n/\\") {
			return nil, fmt.Errorf("invalid destination %q", dest)
		}
	}
	suffix := cfg.JumpSuffix
	if suffix == "" {
		suffix = ".ferret"
	}
	host := target
	if !strings.HasSuffix(host, suffix) {
		host += suffix
	}
	argv := []string{"ssh",
		"-o", "ProxyJump=" + cfg.SSHHost,
		"-o", "UserKnownHostsFile=" + p.KnownHosts,
		"-o", "CertificateFile=" + p.Cert,
		"-i", p.Key,
		"-o", "IdentitiesOnly=yes",
	}
	argv = append(argv, extra...)
	return append(argv, login+"@"+host), nil
}

// certExpiresSoon reports whether the cert at path is missing or expires within margin of now.
func certExpiresSoon(path string, now time.Time, margin time.Duration) bool {
	b, err := os.ReadFile(path)
	if err != nil {
		return true
	}
	c, err := parseCert(strings.TrimSpace(string(b)))
	if err != nil {
		return true
	}
	if c.ValidBefore == ssh.CertTimeInfinity {
		return false
	}
	return now.Add(margin).After(time.Unix(int64(c.ValidBefore), 0))
}

// ensureCert renews the user certificate via POST /api/v1/certs/user if needed.
func ensureCert(ctx context.Context, p clientPaths, now time.Time) error {
	if !certExpiresSoon(p.Cert, now, 5*time.Minute) {
		return nil
	}
	c, _, err := newAPIClient(true)
	if err != nil {
		return err
	}
	signer, priv, err := loadOrCreateKey(p.Key)
	if err != nil {
		return err
	}
	var resp struct {
		Certificate string    `json:"certificate"`
		ValidBefore time.Time `json:"valid_before"`
	}
	err = c.do(ctx, http.MethodPost, "/api/v1/certs/user", map[string]string{
		"public_key": strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))),
	}, &resp)
	var ae *APIError
	if errors.As(err, &ae) && ae.Status == http.StatusUnauthorized {
		return errors.New("your Ferret token is no longer valid: run `ferret login " + c.Server + "`")
	}
	if err != nil {
		return fmt.Errorf("renew certificate: %w", err)
	}
	if _, err := parseCert(resp.Certificate); err != nil {
		return fmt.Errorf("server returned an invalid certificate: %w", err)
	}
	if err := writeFileAtomic(p.Cert, []byte(strings.TrimSpace(resp.Certificate)+"\n"), 0o644); err != nil {
		return err
	}
	if err := addToAgent(priv, resp.Certificate, resp.ValidBefore); err != nil {
		fmt.Fprintf(os.Stderr, "warning: certificate not added to ssh-agent: %v\n", err)
	}
	return nil
}

// ---------- ferret config ----------

const (
	blockBegin = "# BEGIN ferret"
	blockEnd   = "# END ferret"
)

func configCmd() *cobra.Command {
	var write bool
	cmd := &cobra.Command{
		Use:   "config [--write]",
		Short: "Print (or install) the ssh_config snippet and known_hosts line for ProxyJump",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			p, err := paths()
			if err != nil {
				return err
			}
			cfg, err := loadClientConfig()
			if err != nil {
				return err
			}
			if cfg.SSHHost == "" {
				return errors.New("not logged in: run `ferret login <url>`")
			}
			known, _ := os.ReadFile(p.KnownHosts)
			home, err := os.UserHomeDir()
			if err != nil {
				return err
			}
			snippet := sshConfigBlock(cfg, p, filepath.Join(home, ".ssh", "known_hosts.ferret"))
			if !write {
				fmt.Fprint(cmd.OutOrStdout(), snippet)
				fmt.Fprintf(cmd.OutOrStdout(), "\n# ~/.ssh/known_hosts.ferret\n%s", known)
				return nil
			}
			return writeSSHConfig(home, snippet, known, cmd.OutOrStdout())
		},
	}
	cmd.Flags().BoolVar(&write, "write", false, "write ~/.ssh/known_hosts.ferret and a managed block in ~/.ssh/config")
	return cmd
}

func sshConfigBlock(cfg *clientConfig, p clientPaths, knownHostsPath string) string {
	suffix := cfg.JumpSuffix
	if suffix == "" {
		suffix = ".ferret"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s (managed by `ferret config --write`)\n", blockBegin)
	fmt.Fprintf(&b, "Host *%s\n", suffix)
	fmt.Fprintf(&b, "    ProxyJump %s\n", cfg.SSHHost)
	fmt.Fprintf(&b, "    UserKnownHostsFile %s\n", knownHostsPath)
	fmt.Fprintf(&b, "    CertificateFile %s\n", p.Cert)
	fmt.Fprintf(&b, "    IdentityFile %s\n", p.Key)
	fmt.Fprintf(&b, "%s\n", blockEnd)
	return b.String()
}

// replaceBlock replaces the managed block in an ssh_config (or prepends it — Host blocks are
// matched first-wins, and a block at the top cannot be swallowed by a preceding Host/Match).
func replaceBlock(existing, block string) string {
	start := strings.Index(existing, blockBegin)
	if start >= 0 {
		if end := strings.Index(existing[start:], blockEnd); end >= 0 {
			rest := existing[start+end+len(blockEnd):]
			rest = strings.TrimPrefix(rest, "\n")
			return existing[:start] + block + rest
		}
	}
	if existing == "" {
		return block
	}
	return block + "\n" + existing
}

func writeSSHConfig(home, block string, known []byte, out io.Writer) error {
	dir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if len(bytes.TrimSpace(known)) > 0 {
		if err := writeFileAtomic(filepath.Join(dir, "known_hosts.ferret"), known, 0o644); err != nil {
			return err
		}
	}
	cfgPath := filepath.Join(dir, "config")
	existing, err := os.ReadFile(cfgPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	mode := os.FileMode(0o600)
	if fi, err := os.Stat(cfgPath); err == nil {
		mode = fi.Mode().Perm()
	}
	if err := writeFileAtomic(cfgPath, []byte(replaceBlock(string(existing), block)), mode); err != nil {
		return err
	}
	fmt.Fprintf(out, "Updated %s and %s\n", cfgPath, filepath.Join(dir, "known_hosts.ferret"))
	return nil
}

// ---------- ferret request ----------

func requestCmd() *cobra.Command {
	var login, dur, reason, cancelID, revokeID string
	var listAll bool
	cmd := &cobra.Command{
		Use:   "request [<target>] --login L --for 2h --reason \"…\"",
		Short: "Request just-in-time access (or --list, --cancel <id>, --revoke <grant-id>)",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, _, err := newAPIClient(true)
			if err != nil {
				return err
			}
			ctx, out := cmd.Context(), cmd.OutOrStdout()
			switch {
			case listAll:
				items, err := list[core.AccessRequest](ctx, c, "/api/v1/my/requests")
				if err != nil {
					return err
				}
				tw := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
				fmt.Fprintln(tw, "ID\tTARGET\tLOGIN\tDURATION\tSTATUS\tCREATED")
				for _, r := range items {
					fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", r.ID, r.TargetName, r.Login, r.Duration, r.Status, r.CreatedAt.Local().Format(time.DateTime))
				}
				return tw.Flush()
			case cancelID != "":
				if err := c.do(ctx, http.MethodPost, "/api/v1/my/requests/"+url.PathEscape(cancelID)+"/cancel", map[string]any{}, nil); err != nil {
					return err
				}
				fmt.Fprintln(out, "Request canceled.")
				return nil
			case revokeID != "":
				if err := c.do(ctx, http.MethodPost, "/api/v1/grants/"+url.PathEscape(revokeID)+"/revoke", map[string]string{"reason": reason}, nil); err != nil {
					return err
				}
				fmt.Fprintln(out, "Grant revoked.")
				return nil
			}
			if len(args) != 1 || login == "" || reason == "" {
				return errors.New("usage: ferret request <target> --login <login> --for <duration> --reason \"…\"")
			}
			if _, err := time.ParseDuration(dur); err != nil {
				return fmt.Errorf("--for: %w", err)
			}
			var r core.AccessRequest
			if err := c.do(ctx, http.MethodPost, "/api/v1/my/requests", map[string]string{
				"target": args[0], "login": login, "duration": dur, "reason": reason,
			}, &r); err != nil {
				return err
			}
			fmt.Fprintf(out, "Request %s for %s@%s is %s (%d approval(s) required).\n", r.ID, r.Login, r.TargetName, r.Status, r.Required)
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&login, "login", "", "login on the target")
	f.StringVar(&dur, "for", "1h", "requested duration")
	f.StringVar(&reason, "reason", "", "justification shown to approvers")
	f.BoolVar(&listAll, "list", false, "list your requests")
	f.StringVar(&cancelID, "cancel", "", "cancel a pending request")
	f.StringVar(&revokeID, "revoke", "", "revoke a grant")
	return cmd
}

// ---------- ferret policy test ----------

func policyCmd() *cobra.Command {
	root := &cobra.Command{Use: "policy", Short: "Policy tools"}
	var action, from, at, dest string
	test := &cobra.Command{
		Use:   "test <user> <login@target>",
		Short: "Simulate a policy decision",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			login, target, ok := strings.Cut(args[1], "@")
			if !ok || login == "" || target == "" {
				return fmt.Errorf("expected <login>@<target>, got %q", args[1])
			}
			body := map[string]string{"user": args[0], "target": target, "login": login, "action": action}
			if from != "" {
				body["source_ip"] = from
			}
			if dest != "" {
				body["forward_dest"] = dest
			}
			if at != "" {
				t, err := parseAt(at, time.Now())
				if err != nil {
					return err
				}
				body["at"] = t.Format(time.RFC3339)
			}
			c, _, err := newAPIClient(true)
			if err != nil {
				return err
			}
			var d core.Decision
			if err := c.do(cmd.Context(), http.MethodPost, "/api/v1/policies/simulate", body, &d); err != nil {
				return err
			}
			printDecision(cmd.OutOrStdout(), &d)
			return nil
		},
	}
	f := test.Flags()
	f.StringVar(&action, "action", string(core.ActionShell), "connect|shell|exec|sftp|local_forward|remote_forward|agent_forward")
	f.StringVar(&from, "from", "", "source IP")
	f.StringVar(&at, "at", "", `time: RFC 3339 or "Mon 09:00" (next such time, local zone)`)
	f.StringVar(&dest, "dest", "", "forward destination host:port")
	root.AddCommand(test)
	return root
}

var weekdays = map[string]time.Weekday{"sun": 0, "mon": 1, "tue": 2, "wed": 3, "thu": 4, "fri": 5, "sat": 6}

// parseAt accepts RFC 3339, "HH:MM" (today or next day) or "<Day> HH:MM" (next such weekday).
func parseAt(s string, now time.Time) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, nil
	}
	fields := strings.Fields(s)
	day := -1
	hm := ""
	switch len(fields) {
	case 1:
		hm = fields[0]
	case 2:
		d, ok := weekdays[strings.ToLower(fields[0])[:min(3, len(fields[0]))]]
		if !ok {
			return time.Time{}, fmt.Errorf("--at: unknown day %q", fields[0])
		}
		day, hm = int(d), fields[1]
	default:
		return time.Time{}, fmt.Errorf("--at: expected RFC 3339 or \"Mon 09:00\", got %q", s)
	}
	clock, err := time.Parse("15:04", hm)
	if err != nil {
		return time.Time{}, fmt.Errorf("--at: invalid time %q", hm)
	}
	loc := now.Location()
	t := time.Date(now.Year(), now.Month(), now.Day(), clock.Hour(), clock.Minute(), 0, 0, loc)
	if day < 0 {
		if t.Before(now) {
			t = t.AddDate(0, 0, 1)
		}
		return t, nil
	}
	diff := (day - int(t.Weekday()) + 7) % 7
	t = t.AddDate(0, 0, diff)
	if t.Before(now) {
		t = t.AddDate(0, 0, 7)
	}
	return t, nil
}

func printDecision(w io.Writer, d *core.Decision) {
	verdict := "DENIED"
	if d.Allowed {
		verdict = "ALLOWED"
	}
	fmt.Fprintf(w, "%s", verdict)
	if d.Policy != "" {
		fmt.Fprintf(w, " by %s", d.Policy)
	}
	fmt.Fprintln(w)
	for _, r := range d.Reasons {
		fmt.Fprintf(w, "  reason: %s\n", r)
	}
	if d.NeedsApproval != nil {
		fmt.Fprintf(w, "  needs approval (max %s)\n", d.NeedsApproval.MaxDuration)
	}
	if d.NeedsMFA {
		fmt.Fprintln(w, "  needs a stronger authentication (MFA)")
	}
	if d.Allowed {
		perm, _ := json.Marshal(d.Permissions)
		fmt.Fprintf(w, "  permissions: %s\n", perm)
		if d.MaxSession > 0 {
			fmt.Fprintf(w, "  max session: %s\n", d.MaxSession)
		}
	}
	if len(d.Trace) > 0 {
		fmt.Fprintln(w, "trace:")
		for _, s := range d.Trace {
			m := "no match"
			if s.Matched {
				m = "matched"
			}
			fmt.Fprintf(w, "  %-24s %-5s %s", s.Policy, s.Effect, m)
			if len(s.Failed) > 0 {
				fmt.Fprintf(w, "; failed: %s", strings.Join(s.Failed, "; "))
			}
			if s.Note != "" {
				fmt.Fprintf(w, " (%s)", s.Note)
			}
			fmt.Fprintln(w)
		}
	}
}
