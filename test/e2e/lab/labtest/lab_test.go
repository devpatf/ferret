//go:build e2e

// Package labtest is the end-to-end suite that runs against a deployed lab (test/e2e/lab/up.sh):
// real OpenSSH clients → Ferret → OpenSSH targets on another host, Dex as IdP and an S3 store with
// Object Lock as WORM sink. Run with test/e2e/lab/verify.sh.
package labtest

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
	"golang.org/x/crypto/ssh"
)

type env struct {
	URL, SSHHost, SSHPort, EdgeIP, State, Bin string
}

func loadEnv(t *testing.T) env {
	e := env{
		URL:    os.Getenv("FERRET_E2E_URL"),
		EdgeIP: os.Getenv("FERRET_E2E_EDGE_IP"),
		State:  os.Getenv("FERRET_E2E_STATE"),
		Bin:    os.Getenv("FERRET_E2E_BIN"),
	}
	hp := os.Getenv("FERRET_E2E_SSH")
	if e.URL == "" || hp == "" || e.EdgeIP == "" || e.State == "" {
		t.Skip("FERRET_E2E_URL, FERRET_E2E_SSH, FERRET_E2E_EDGE_IP and FERRET_E2E_STATE are required")
	}
	var err error
	e.SSHHost, e.SSHPort, err = net.SplitHostPort(hp)
	must(t, err)
	return e
}

func (e env) secret(t *testing.T, name string) string {
	b, err := os.ReadFile(filepath.Join(e.State, name))
	must(t, err, "read ", name, ": ")
	return strings.TrimSpace(string(b))
}

// persisted bootstrap state so the suite can be re-run against the same lab.
type adminState struct {
	Password   string `json:"password"`
	TOTPSecret string `json:"totp_secret"`
	Token      string `json:"token"`
}

const adminName = "admin"

func TestLab(t *testing.T) {
	e := loadEnv(t)
	adm, admWeb := bootstrap(t, e)
	work := t.TempDir()
	k := newSSHKit(t, e, work)
	// auditor (separation of duties: admins cannot read the audit log): Dex mock connector user
	// whose IdP group "authors" maps to the auditor role.
	aud := newCookieClient(t, e.URL)
	aud.oidcLogin("dex", "mock", "", "")

	t.Run("configure", func(t *testing.T) { configure(t, e, adm, admWeb, k) })
	t.Run("ssh direct exec", func(t *testing.T) {
		out := k.run(t, k.direct("root@edge01", "echo e2e-$((6*7)); id -un"))
		if !strings.Contains(out, "e2e-42") || !strings.Contains(out, "root") {
			t.Fatalf("unexpected output: %q", out)
		}
	})
	t.Run("ssh proxyjump with host cert", func(t *testing.T) {
		out := k.run(t, k.jump("deploy@edge01.ferret", "echo jump-ok; id -un"))
		if !strings.Contains(out, "jump-ok") || !strings.Contains(out, "deploy") {
			t.Fatalf("unexpected output: %q", out)
		}
	})
	t.Run("scp sftp rsync", func(t *testing.T) { fileTransfers(t, k) })
	t.Run("local forward", func(t *testing.T) { localForward(t, k) })
	t.Run("pty session recorded", func(t *testing.T) { ptySession(t, aud, k) })
	t.Run("policy denials", func(t *testing.T) { denials(t, aud, k) })
	t.Run("revalidation terminates session", func(t *testing.T) { revalidation(t, adm, aud, k) })
	t.Run("ticket login", func(t *testing.T) { ticketLogin(t, e, adm) })
	t.Run("oidc browser approval and jit", func(t *testing.T) { oidcFlows(t, e, adm, k) })
	t.Run("cli login certificate", func(t *testing.T) { cliLogin(t, e, k) })
	t.Run("audit integrity and worm", func(t *testing.T) { integrity(t, e, work) })
}

// ---------- bootstrap ----------

func bootstrap(t *testing.T, e env) (*apiClient, *apiClient) {
	statePath := filepath.Join(e.State, "e2e-admin.json")
	var st adminState
	if b, err := os.ReadFile(statePath); err == nil {
		_ = json.Unmarshal(b, &st)
	}
	cc := newCookieClient(t, e.URL)
	var sys struct {
		SetupRequired bool `json:"setup_required"`
	}
	cc.do("GET", "/api/v1/system", nil, &sys)
	if sys.SetupRequired {
		token := e.secret(t, "setup_token")
		var begin struct {
			SetupID string `json:"setup_id"`
			TOTP    struct {
				Secret string `json:"secret"`
			} `json:"totp"`
		}
		cc.do("POST", "/api/v1/setup/begin", map[string]any{"token": token, "username": adminName}, &begin)
		st.Password = "E2e-" + hex.EncodeToString(randBytes(12))
		st.TOTPSecret = begin.TOTP.Secret
		code, err := totp.GenerateCode(st.TOTPSecret, time.Now())
		must(t, err)
		cc.do("POST", "/api/v1/setup/finish", map[string]any{"token": token, "setup_id": begin.SetupID, "password": st.Password, "totp": code}, nil)
	} else {
		if st.Password == "" {
			t.Fatal("lab already set up but no e2e-admin.json state: run down.sh --purge and up.sh again")
		}
		var res struct {
			MFARequired bool   `json:"mfa_required"`
			MFAToken    string `json:"mfa_token"`
		}
		cc.do("POST", "/api/v1/auth/login", map[string]any{"username": adminName, "password": st.Password}, &res)
		if res.MFARequired {
			waitNextTOTPWindow()
			code, _ := totp.GenerateCode(st.TOTPSecret, time.Now())
			cc.do("POST", "/api/v1/auth/mfa", map[string]any{"mfa_token": res.MFAToken, "totp": code}, nil)
		}
	}
	m := cc.refreshCSRF()
	if m.User.Name != adminName {
		t.Fatalf("logged in as %q", m.User.Name)
	}
	if st.Token != "" {
		if r := newTokenClient(t, e.URL, st.Token).raw("GET", "/api/v1/me", nil); r.Code == 200 {
			return newTokenClient(t, e.URL, st.Token), cc
		}
	}
	var tok struct {
		Secret string `json:"secret"`
	}
	cc.do("POST", "/api/v1/me/tokens", map[string]any{"name": "e2e-" + time.Now().Format("150405"),
		"scopes":     []string{"read", "targets:write", "policies:write", "users:write", "audit:read", "audit:export", "requests:decide"},
		"expires_in": "24h"}, &tok)
	st.Token = tok.Secret
	b, _ := json.MarshalIndent(st, "", "  ")
	must(t, os.WriteFile(statePath, b, 0o600))
	return newTokenClient(t, e.URL, st.Token), cc
}

// TOTP codes are single-use per window (replay protection): wait for a fresh window.
func waitNextTOTPWindow() {
	time.Sleep(time.Duration(30-time.Now().Unix()%30+1) * time.Second)
}

func randBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

// ---------- configuration ----------

type target struct {
	ID          string            `json:"id"`
	Name        string            `json:"name"`
	Address     string            `json:"address"`
	Port        int               `json:"port"`
	Tags        map[string]string `json:"tags"`
	Auth        string            `json:"auth"`
	Enabled     bool              `json:"enabled"`
	HostKeyPins []string          `json:"host_key_pins"`
}

func configure(t *testing.T, e env, adm, admWeb *apiClient, k *sshKit) {
	hostCA := adm.do("GET", "/api/v1/ca/host.pub", nil, nil)
	k.writeConfig(t, string(hostCA.Body))
	for _, tg := range []target{
		{Name: "edge01", Address: e.EdgeIP, Port: 2201, Tags: map[string]string{"env": "lab", "role": "web"}, Auth: "ferret-ca", Enabled: true},
		{Name: "edge02", Address: e.EdgeIP, Port: 2202, Tags: map[string]string{"env": "lab", "role": "db"}, Auth: "ferret-ca", Enabled: true},
	} {
		var cur target
		if r := adm.raw("GET", "/api/v1/targets/"+tg.Name, nil); r.Code == 200 {
			must(t, r.json(&cur))
		} else {
			adm.do("POST", "/api/v1/targets", tg, &cur)
		}
		if len(cur.HostKeyPins) == 0 {
			var test struct {
				Reachable   bool   `json:"reachable"`
				Fingerprint string `json:"fingerprint"`
				Randomart   string `json:"randomart"`
				Error       string `json:"error"`
			}
			adm.do("POST", "/api/v1/targets/"+cur.ID+"/test", nil, &test)
			if !test.Reachable || test.Fingerprint == "" {
				t.Fatalf("target %s not reachable: %s", tg.Name, test.Error)
			}
			adm.do("POST", "/api/v1/targets/"+cur.ID+"/pin", map[string]string{"fingerprint": test.Fingerprint}, nil)
			t.Logf("pinned %s %s", tg.Name, test.Fingerprint)
		}
	}

	var users list[struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}]
	adm.do("GET", "/api/v1/users", nil, &users)
	adminID := ""
	for _, u := range users.Items {
		if u.Name == adminName {
			adminID = u.ID
		}
	}
	if adminID == "" {
		t.Fatal("admin user not found")
	}
	var g struct {
		ID string `json:"id"`
	}
	if r := adm.raw("GET", "/api/v1/groups/ops", nil); r.Code == 200 {
		must(t, r.json(&g))
	} else {
		adm.do("POST", "/api/v1/groups", map[string]any{"name": "ops"}, &g)
	}
	adm.do("PUT", "/api/v1/groups/"+g.ID+"/members", map[string]any{"user_ids": []string{adminID}}, nil)

	policies := []map[string]any{
		{"name": "lab-ops", "effect": "allow", "priority": 10, "enabled": true,
			"subjects": map[string]any{"groups": []string{"ops"}}, "targets": map[string]any{"tags": map[string]string{"env": "lab"}},
			"logins":      []string{"root", "deploy"},
			"permissions": map[string]any{"shell": true, "exec": true, "sftp": true, "local_forward": []string{"localhost:5432"}},
			"recording":   map[string]any{"mode": "full", "capture_input": false, "capture_exec_output": 1048576}},
		{"name": "no-sftp-edge02", "effect": "deny", "priority": 0, "enabled": true,
			"subjects": map[string]any{"groups": []string{"ops"}}, "targets": map[string]any{"names": []string{"edge02"}},
			"permissions": map[string]any{"sftp": true}},
		{"name": "alice-deploy", "effect": "allow", "priority": 5, "enabled": true,
			"subjects": map[string]any{"users": []string{"alice"}}, "targets": map[string]any{"names": []string{"edge01"}},
			"logins": []string{"deploy"}, "permissions": map[string]any{"shell": true, "exec": true}},
		{"name": "alice-postgres-jit", "effect": "allow", "priority": 5, "enabled": true,
			"subjects": map[string]any{"users": []string{"alice"}}, "targets": map[string]any{"names": []string{"edge01"}},
			"logins": []string{"postgres"}, "permissions": map[string]any{"shell": true, "exec": true},
			"conditions": map[string]any{"require_approval": map[string]any{"approvers": map[string]any{"users": []string{adminName}}, "max_duration": "1h"}}},
	}
	for _, p := range policies {
		name := p["name"].(string)
		if r := adm.raw("GET", "/api/v1/policies/"+name, nil); r.Code == 200 {
			adm.do("PUT", "/api/v1/policies/"+name, p, nil)
		} else {
			adm.do("POST", "/api/v1/policies", p, nil)
		}
	}

	// admin's SSH key (idempotent: conflict means already registered)
	if r := admWeb.raw("POST", "/api/v1/me/keys", map[string]any{"public_key": k.pub, "comment": "e2e"}); r.Code/100 != 2 && r.Code != 409 {
		t.Fatalf("add key: %d %s", r.Code, r.Body)
	}

	// WORM sink on the lab's S3 store (reachable as s3:9000 inside the hub's compose network)
	admWeb.do("PUT", "/api/v1/audit/sinks", []map[string]any{{
		"id": "worm", "kind": "s3", "name": "RustFS WORM", "required": true, "enabled": true,
		"options": map[string]any{"endpoint": "s3:9000", "bucket": "ferret-audit", "region": "us-east-1", "access_key": "ferretlab",
			"secret_key": e.secret(t, "s3_secret"), "insecure": true, "mode": "COMPLIANCE", "retention_days": 1, "segment_seconds": 30},
	}}, nil)

	// policy simulator explains a decision
	var dec struct {
		Allowed bool   `json:"allowed"`
		Policy  string `json:"policy"`
	}
	adm.do("POST", "/api/v1/policies/simulate", map[string]any{"user": adminName, "target": "edge02", "login": "root", "action": "sftp"}, &dec)
	if dec.Allowed || dec.Policy != "no-sftp-edge02" {
		t.Fatalf("simulator: %+v", dec)
	}
}

// ---------- OpenSSH client kit ----------

type sshKit struct {
	e                   env
	dir, key, pub, conf string
}

func newSSHKit(t *testing.T, e env, dir string) *sshKit {
	key := filepath.Join(dir, "id_ed25519")
	must(t, exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "ferret-e2e", "-f", key).Run())
	pub, err := os.ReadFile(key + ".pub")
	must(t, err)
	k := &sshKit{e: e, dir: dir, key: key, pub: strings.TrimSpace(string(pub)), conf: filepath.Join(dir, "ssh_config")}
	return k
}

// writeConfig writes ssh_config + known_hosts with Ferret's host CA (strict host key checking for
// both the bastion itself and the intercepted *.ferret targets).
func (k *sshKit) writeConfig(t *testing.T, hostCA string) {
	known := filepath.Join(k.dir, "known_hosts")
	line := fmt.Sprintf("@cert-authority [%s]:%s,%s,*.ferret %s\n", k.e.SSHHost, k.e.SSHPort, k.e.SSHHost, strings.TrimSpace(hostCA))
	must(t, os.WriteFile(known, []byte(line), 0o600))
	conf := fmt.Sprintf(`Host *.ferret
    ProxyJump %s@%s:%s
Host *
    IdentityFile %s
    IdentitiesOnly yes
    BatchMode yes
    StrictHostKeyChecking yes
    UserKnownHostsFile %s
    GlobalKnownHostsFile /dev/null
    LogLevel ERROR
    ConnectTimeout 15
    ServerAliveInterval 5
`, adminName, k.e.SSHHost, k.e.SSHPort, k.key, known)
	must(t, os.WriteFile(k.conf, []byte(conf), 0o600))
}

func (k *sshKit) direct(user, cmd string) *exec.Cmd {
	return exec.Command("ssh", "-F", k.conf, "-p", k.e.SSHPort, "-l", user, k.e.SSHHost, cmd)
}

func (k *sshKit) jump(dest, cmd string) *exec.Cmd {
	return exec.Command("ssh", "-F", k.conf, dest, cmd)
}

func (k *sshKit) run(t *testing.T, c *exec.Cmd) string {
	t.Helper()
	var out bytes.Buffer
	c.Stdout, c.Stderr = &out, &out
	if err := c.Run(); err != nil {
		t.Fatalf("%v: %v\n%s", c.Args, err, out.String())
	}
	return out.String()
}

func (k *sshKit) fails(t *testing.T, c *exec.Cmd) string {
	t.Helper()
	out, err := c.CombinedOutput()
	if err == nil {
		t.Fatalf("%v unexpectedly succeeded:\n%s", c.Args, out)
	}
	return string(out)
}

// ---------- scenarios ----------

func fileTransfers(t *testing.T, k *sshKit) {
	payload := make([]byte, 3<<20)
	_, _ = rand.Read(payload)
	src := filepath.Join(k.dir, "payload.bin")
	must(t, os.WriteFile(src, payload, 0o600))
	sum := sha256.Sum256(payload)

	k.run(t, exec.Command("scp", "-F", k.conf, "-q", src, "root@edge01.ferret:/tmp/e2e-scp.bin"))
	back := filepath.Join(k.dir, "back.bin")
	k.run(t, exec.Command("scp", "-F", k.conf, "-q", "root@edge01.ferret:/tmp/e2e-scp.bin", back))
	got, _ := os.ReadFile(back)
	if sha256.Sum256(got) != sum {
		t.Fatal("scp round trip changed the data")
	}

	batch := filepath.Join(k.dir, "sftp.batch")
	must(t, os.WriteFile(batch, []byte("mkdir /tmp/e2e-sftp\nput "+src+" /tmp/e2e-sftp/p.bin\nrename /tmp/e2e-sftp/p.bin /tmp/e2e-sftp/q.bin\nls /tmp/e2e-sftp\nrm /tmp/e2e-sftp/q.bin\nrmdir /tmp/e2e-sftp\n"), 0o600))
	k.run(t, exec.Command("sftp", "-F", k.conf, "-b", batch, "root@edge01.ferret"))

	rdir := filepath.Join(k.dir, "rs")
	must(t, os.MkdirAll(rdir, 0o700))
	for i := 0; i < 5; i++ {
		must(t, os.WriteFile(filepath.Join(rdir, fmt.Sprintf("f%d.txt", i)), []byte(strings.Repeat("ferret ", 1000*(i+1))), 0o600))
	}
	k.run(t, exec.Command("rsync", "-az", "-e", "ssh -F "+k.conf, rdir+"/", "root@edge01.ferret:/tmp/e2e-rsync/"))
	out := k.run(t, k.jump("root@edge01.ferret", "ls /tmp/e2e-rsync | wc -l; sha256sum /tmp/e2e-scp.bin"))
	if !strings.Contains(out, "5") || !strings.Contains(out, hex.EncodeToString(sum[:])) {
		t.Fatalf("remote state: %q", out)
	}
}

func localForward(t *testing.T, k *sshKit) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	must(t, err)
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c := exec.CommandContext(ctx, "ssh", "-F", k.conf, "-N", "-o", "ExitOnForwardFailure=yes",
		"-L", fmt.Sprintf("127.0.0.1:%d:localhost:5432", port), "root@edge01.ferret")
	must(t, c.Start())
	defer func() { cancel(); _ = c.Wait() }()
	var conn net.Conn
	eventually(t, 15*time.Second, "forward listener", func() bool {
		conn, err = net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), time.Second)
		return err == nil
	})
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	msg := "ping-through-ferret\n"
	_, err = conn.Write([]byte(msg))
	must(t, err)
	line, err := bufio.NewReader(conn).ReadString('\n')
	must(t, err)
	if line != msg {
		t.Fatalf("echo mismatch: %q", line)
	}
	// forwarding elsewhere is denied by policy
	wctx, wcancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer wcancel()
	w := exec.CommandContext(wctx, "ssh", "-F", k.conf, "-W", "localhost:22", "root@edge01.ferret")
	w.Stdin = strings.NewReader("")
	if out, err := w.CombinedOutput(); err == nil && wctx.Err() == nil {
		t.Fatalf("forward to localhost:22 was not denied: %s", out)
	} else if wctx.Err() != nil {
		t.Fatal("denied forward hung instead of failing")
	}
}

type session struct {
	ID          string  `json:"id"`
	UserName    string  `json:"user_name"`
	TargetName  string  `json:"target_name"`
	Login       string  `json:"login"`
	Via         string  `json:"via"`
	RecordingID string  `json:"recording_id"`
	EndedAt     *string `json:"ended_at"`
	Live        bool    `json:"live"`
}

func ptySession(t *testing.T, aud *apiClient, k *sshKit) {
	c := exec.Command("ssh", "-F", k.conf, "-tt", "root@edge01.ferret")
	c.Stdin = strings.NewReader("echo pty-marker-$((20+22))\nexit\n")
	out := k.run(t, c)
	if !strings.Contains(out, "pty-marker-42") {
		t.Fatalf("pty output: %q", out)
	}
	var sessions list[session]
	var s session
	eventually(t, 30*time.Second, "sealed recording with the pty output", func() bool {
		aud.do("GET", "/api/v1/sessions"+q("target", "edge01", "limit", "5"), nil, &sessions)
		for _, x := range sessions.Items {
			if x.EndedAt == nil || x.RecordingID == "" {
				continue
			}
			var v struct {
				OK bool `json:"ok"`
			}
			if r := aud.raw("GET", "/api/v1/sessions/"+x.ID+"/recording/verify", nil); r.Code != 200 || r.json(&v) != nil || !v.OK {
				continue
			}
			if r := aud.raw("GET", "/api/v1/sessions/"+x.ID+"/recording", nil); r.Code == 200 && bytes.Contains(r.Body, []byte("pty-marker-42")) {
				s = x
				return true
			}
		}
		return false
	})
	var hits []struct {
		SessionID string `json:"session_id"`
	}
	eventually(t, 20*time.Second, "search hit", func() bool {
		r := aud.raw("GET", "/api/v1/recordings/search"+q("q", "pty-marker-42"), nil)
		if r.Code != 200 {
			return false
		}
		var l list[struct {
			SessionID string `json:"session_id"`
		}]
		if r.json(&l) == nil && len(l.Items) > 0 {
			return true
		}
		return r.json(&hits) == nil && len(hits) > 0
	})
	var evs list[struct {
		Type string `json:"type"`
	}]
	aud.do("GET", "/api/v1/audit/events"+q("session", s.ID, "limit", "200"), nil, &evs)
	seen := map[string]bool{}
	for _, ev := range evs.Items {
		seen[ev.Type] = true
	}
	for _, want := range []string{"session.started", "channel.opened", "recording.sealed", "session.ended"} {
		if !seen[want] {
			t.Errorf("missing %s in session events (have %v)", want, seen)
		}
	}
	var sftp list[struct{ Type string }]
	aud.do("GET", "/api/v1/audit/events"+q("type", "sftp.op", "limit", "5"), nil, &sftp)
	if len(sftp.Items) == 0 {
		t.Error("no sftp.op events recorded")
	}
}

func denials(t *testing.T, adm *apiClient, k *sshKit) {
	k.fails(t, k.jump("postgres@edge01.ferret", "true"))                                    // only alice (with approval)
	k.fails(t, exec.Command("sftp", "-F", k.conf, "-b", "/dev/null", "root@edge02.ferret")) // deny rule
	out := k.run(t, k.jump("root@edge02.ferret", "echo shell-still-ok"))
	if !strings.Contains(out, "shell-still-ok") {
		t.Fatalf("scoped deny blocked shell: %q", out)
	}
	k.fails(t, k.direct("root@nosuchtarget", "true"))
	var evs list[struct{ Type string }]
	adm.do("GET", "/api/v1/audit/events"+q("type", "channel.denied", "limit", "5"), nil, &evs)
	if len(evs.Items) == 0 {
		t.Error("no channel.denied event for the sftp denial")
	}
}

func revalidation(t *testing.T, adm, aud *apiClient, k *sshKit) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, "ssh", "-F", k.conf, "root@edge02.ferret", "echo running; sleep 80")
	var out syncBuffer
	c.Stdout, c.Stderr = &out, &out
	must(t, c.Start())
	done := make(chan error, 1)
	go func() { done <- c.Wait() }()
	eventually(t, 20*time.Second, "remote command running", func() bool { return strings.Contains(out.String(), "running") })
	var p map[string]any
	adm.do("GET", "/api/v1/policies/lab-ops", nil, &p)
	p["enabled"] = false
	adm.do("PUT", "/api/v1/policies/lab-ops", p, nil)
	defer func() {
		p["enabled"] = true
		adm.do("PUT", "/api/v1/policies/lab-ops", p, nil)
	}()
	select {
	case <-done:
		t.Logf("session ended after policy change: %s", strings.TrimSpace(out.String()))
	case <-time.After(20 * time.Second):
		t.Fatal("session survived disabling its policy")
	}
	var evs list[struct {
		Type string         `json:"type"`
		Data map[string]any `json:"data"`
	}]
	aud.do("GET", "/api/v1/audit/events"+q("type", "session.terminated", "limit", "1"), nil, &evs)
	if len(evs.Items) == 0 {
		t.Error("no session.terminated event")
	}
}

func ticketLogin(t *testing.T, e env, adm *apiClient) {
	var res struct {
		Secret string `json:"secret"`
	}
	adm.do("POST", "/api/v1/tickets", map[string]any{"target": "edge01", "login": "deploy", "label": "contractor", "valid_for": "1h", "uses": 1}, &res)
	if res.Secret == "" {
		t.Fatal("no ticket secret")
	}
	dial := func(secret string) (*ssh.Client, error) {
		cfg := &ssh.ClientConfig{
			User:            "deploy@edge01",
			HostKeyCallback: ssh.InsecureIgnoreHostKey(), // host CA is verified by the OpenSSH scenarios
			Auth: []ssh.AuthMethod{ssh.KeyboardInteractive(func(_, _ string, qs []string, _ []bool) ([]string, error) {
				ans := make([]string, len(qs))
				for i := range qs {
					ans[i] = secret
				}
				return ans, nil
			})},
			Timeout: 15 * time.Second,
		}
		return ssh.Dial("tcp", net.JoinHostPort(e.SSHHost, e.SSHPort), cfg)
	}
	cl, err := dial(res.Secret)
	must(t, err, "ticket login: ")
	sess, err := cl.NewSession()
	must(t, err)
	out, err := sess.CombinedOutput("id -un")
	cl.Close()
	must(t, err)
	if strings.TrimSpace(string(out)) != "deploy" {
		t.Fatalf("ticket session ran as %q", out)
	}
	if _, err := dial(res.Secret); err == nil {
		t.Fatal("single-use ticket accepted twice")
	}
}

var codeRe = regexp.MustCompile(`/a/([A-Z0-9]{4}-[A-Z0-9]{4})`)

// browserLogin starts an SSH login without keys, extracts the approval code and lets approve() confirm it.
func browserLogin(t *testing.T, e env, user string, approve func(code string)) *ssh.Client {
	codes := make(chan string, 1)
	cfg := &ssh.ClientConfig{
		User:            user,
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Auth: []ssh.AuthMethod{ssh.KeyboardInteractive(func(_, instruction string, qs []string, _ []bool) ([]string, error) {
			if m := codeRe.FindStringSubmatch(instruction); m != nil {
				codes <- m[1]
				approve(m[1])
			}
			return make([]string, len(qs)), nil
		})},
		Timeout: 30 * time.Second,
	}
	cl, err := ssh.Dial("tcp", net.JoinHostPort(e.SSHHost, e.SSHPort), cfg)
	must(t, err, "browser login: ")
	return cl
}

func runRemote(t *testing.T, cl *ssh.Client, cmd string) string {
	s, err := cl.NewSession()
	must(t, err)
	defer s.Close()
	out, err := s.CombinedOutput(cmd)
	must(t, err, cmd, ": ", string(out))
	return strings.TrimSpace(string(out))
}

func oidcFlows(t *testing.T, e env, adm *apiClient, k *sshKit) {
	alice := newCookieClient(t, e.URL)
	alice.oidcLogin("dex", "local", "alice@example.com", e.secret(t, "alice_password"))
	m := alice.refreshCSRF()
	if m.User.Name != "alice" {
		t.Fatalf("OIDC user %q", m.User.Name)
	}

	// SSH login confirmed in the browser by alice
	cl := browserLogin(t, e, "deploy@edge01", func(code string) {
		var view struct {
			Target   string `json:"target"`
			Login    string `json:"login"`
			SourceIP string `json:"source_ip"`
		}
		alice.do("GET", "/api/v1/approvals/"+code, nil, &view)
		if view.Target != "edge01" || view.Login != "deploy" {
			t.Errorf("approval view: %+v", view)
		}
		approveFresh(t, alice, e, code)
	})
	if got := runRemote(t, cl, "id -un"); got != "deploy" {
		t.Fatalf("browser login ran as %q", got)
	}
	cl.Close()

	// just-in-time: postgres needs an approved request (revoke leftovers of earlier runs first)
	var grants list[struct {
		ID    string `json:"id"`
		Login string `json:"login"`
	}]
	adm.do("GET", "/api/v1/grants", nil, &grants)
	for _, g := range grants.Items {
		if g.Login == "postgres" {
			adm.do("POST", "/api/v1/grants/"+g.ID+"/revoke", map[string]any{}, nil)
		}
	}
	var req struct {
		ID string `json:"id"`
	}
	alice.do("POST", "/api/v1/my/requests", map[string]any{"target": "edge01", "login": "postgres", "duration": "30m", "reason": "e2e maintenance"}, &req)
	if r := alice.raw("POST", "/api/v1/requests/"+req.ID+"/decide", map[string]any{"decision": "approved"}); r.Code/100 == 2 {
		t.Fatal("requester could approve their own request")
	}
	adm.do("POST", "/api/v1/requests/"+req.ID+"/decide", map[string]any{"decision": "approved", "comment": "ok"}, nil)
	cl = browserLogin(t, e, "postgres@edge01", func(code string) {
		approveFresh(t, alice, e, code)
	})
	if got := runRemote(t, cl, "id -un"); got != "postgres" {
		t.Fatalf("jit login ran as %q", got)
	}
	cl.Close()

	// Dex mock connector: group "authors" maps to the auditor role
	kt := newCookieClient(t, e.URL)
	kt.oidcLogin("dex", "mock", "", "")
	km := kt.refreshCSRF()
	isAuditor := false
	for _, r := range km.Roles {
		isAuditor = isAuditor || r == "auditor"
	}
	if !isAuditor {
		t.Fatalf("group→role mapping failed: roles %v groups %v", km.Roles, km.Groups)
	}
	if r := kt.raw("GET", "/api/v1/integrity", nil); r.Code != 200 {
		t.Fatalf("auditor cannot read integrity: %d", r.Code)
	}
	if r := kt.raw("POST", "/api/v1/targets", map[string]any{"name": "x", "address": "192.0.2.1"}); r.Code != 403 {
		t.Fatalf("auditor could change config: %d", r.Code)
	}
}

func cliLogin(t *testing.T, e env, k *sshKit) {
	alice := newCookieClient(t, e.URL)
	alice.oidcLogin("dex", "local", "alice@example.com", e.secret(t, "alice_password"))
	verifier := base64.RawURLEncoding.EncodeToString(randBytes(32))
	state := base64.RawURLEncoding.EncodeToString(randBytes(16))
	ch := sha256.Sum256([]byte(verifier))
	var auth struct {
		RedirectURL string `json:"redirect_url"`
	}
	alice.do("POST", "/api/v1/cli/authorize", map[string]any{"port": 53682, "state": state,
		"code_challenge": base64.RawURLEncoding.EncodeToString(ch[:]), "code_challenge_method": "S256"}, &auth)
	ru, err := url.Parse(auth.RedirectURL)
	must(t, err)
	if ru.Hostname() != "127.0.0.1" || ru.Query().Get("state") != state {
		t.Fatalf("redirect: %s", auth.RedirectURL)
	}
	key := filepath.Join(k.dir, "alice_key")
	must(t, exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key).Run())
	pub, _ := os.ReadFile(key + ".pub")
	anon := newTokenClient(t, e.URL, "")
	var ex struct {
		Certificate string `json:"certificate"`
	}
	anon.do("POST", "/api/v1/cli/exchange", map[string]any{"code": ru.Query().Get("code"), "code_verifier": verifier, "public_key": string(pub)}, &ex)
	must(t, os.WriteFile(key+"-cert.pub", []byte(ex.Certificate+"\n"), 0o600))
	if r := anon.raw("POST", "/api/v1/cli/exchange", map[string]any{"code": ru.Query().Get("code"), "code_verifier": verifier, "public_key": string(pub)}); r.Code/100 == 2 {
		t.Fatal("CLI code accepted twice")
	}
	c := exec.Command("ssh", "-F", "/dev/null", "-o", "IdentityFile="+key, "-o", "CertificateFile="+key+"-cert.pub",
		"-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
		"-o", "UserKnownHostsFile="+filepath.Join(k.dir, "known_hosts"), "-o", "GlobalKnownHostsFile=/dev/null",
		"-p", k.e.SSHPort, "-l", "deploy@edge01", k.e.SSHHost, "id -un")
	out := k.run(t, c)
	if !strings.Contains(out, "deploy") {
		t.Fatalf("cert login: %q", out)
	}
}

func integrity(t *testing.T, e env, work string) {
	// fresh auditor login (export requires a recent authentication)
	adm := newCookieClient(t, e.URL)
	adm.oidcLogin("dex", "mock", "", "")
	var res struct {
		OK    bool   `json:"ok"`
		Error string `json:"error"`
	}
	adm.do("POST", "/api/v1/integrity/verify", map[string]any{"full": true}, &res)
	if !res.OK {
		t.Fatalf("full verify: %s", res.Error)
	}
	var st struct {
		Broken          bool `json:"broken"`
		DeliveryHealthy bool `json:"delivery_healthy"`
		Sinks           []struct {
			ID        string `json:"id"`
			Healthy   bool   `json:"healthy"`
			LastError string `json:"last_error"`
			LagEvents int64  `json:"lag_events"`
		} `json:"sinks"`
		LastCheckpoint *struct {
			Seq int64 `json:"seq"`
		} `json:"last_checkpoint"`
	}
	eventually(t, 90*time.Second, "WORM sink delivery", func() bool {
		adm.do("GET", "/api/v1/integrity", nil, &st)
		return !st.Broken && st.DeliveryHealthy && len(st.Sinks) == 1 && st.Sinks[0].Healthy && st.Sinks[0].LagEvents == 0
	})
	if st.LastCheckpoint == nil {
		t.Fatal("no checkpoint yet")
	}

	r := adm.raw("POST", "/api/v1/audit/export", map[string]any{"from": time.Now().Add(-24 * time.Hour), "to": time.Now().Add(time.Minute), "include_recordings": true})
	if r.Code != 200 {
		t.Fatalf("export: %d %s", r.Code, truncate(string(r.Body), 300))
	}
	bundle := filepath.Join(work, "audit.ferret-audit")
	must(t, os.WriteFile(bundle, r.Body, 0o600))
	if e.Bin == "" {
		t.Skip("FERRET_E2E_BIN not set: skipping offline verification")
	}
	args := []string{"audit", "verify", bundle, "--seal-key", e.secret(t, "seal_key"),
		"--against", "s3://ferret-audit", "--s3-insecure"}
	c := exec.Command(e.Bin, args...)
	c.Env = append(os.Environ(),
		"FERRET_S3_ENDPOINT="+net.JoinHostPort(e.SSHHost, "9100"), "FERRET_S3_ACCESS_KEY=ferretlab",
		"FERRET_S3_SECRET_KEY="+e.secret(t, "s3_secret"), "FERRET_S3_INSECURE=1", "FERRET_S3_REGION=us-east-1")
	out, err := c.CombinedOutput()
	t.Logf("offline verify:\n%s", out)
	if err != nil || !strings.Contains(string(out), "RESULT: OK") {
		t.Fatalf("offline verification failed: %v", err)
	}
}

// syncBuffer is a bytes.Buffer safe for concurrent writes (process output) and reads (test).
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}
func (s *syncBuffer) String() string { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

// approveFresh approves an SSH login; a stale session must re-authenticate first (spec §4.2).
func approveFresh(t *testing.T, alice *apiClient, e env, code string) {
	r := alice.raw("POST", "/api/v1/approvals/"+code+"/approve", map[string]any{})
	if r.Code == 403 && r.errCode() == "reauth_required" {
		alice.oidcReauth("dex", "local", "alice@example.com", e.secret(t, "alice_password"))
		r = alice.raw("POST", "/api/v1/approvals/"+code+"/approve", map[string]any{})
	}
	if r.Code/100 != 2 {
		t.Errorf("approve %s: %d %s", code, r.Code, truncate(string(r.Body), 300))
	}
}
