package sshd

import (
	"context"
	"crypto/rand"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/devpatf/ferret/internal/audit"
	"github.com/devpatf/ferret/internal/core"
)

func TestDirectExecAndShell(t *testing.T) {
	e := newEnv(t)
	c := e.mustDial("root@db01", ssh.PublicKeys(e.aliceKey))

	r := run(t, c, "echo hello ferret")
	if r.stdout != "hello ferret\n" || r.code != 0 {
		t.Fatalf("exec: %+v", r)
	}
	r = run(t, c, "fail")
	if r.code != 3 || r.stderr != "boom\n" {
		t.Fatalf("exit status/stderr passthrough: %+v", r)
	}
	sh := openShell(t, c)
	waitFor(t, "welcome", func() bool { return strings.Contains(sh.out.String(), "welcome root") })
	io.WriteString(sh.in, "ls\r")
	waitFor(t, "echo", func() bool { return strings.Contains(sh.out.String(), "echo: ls") })
	io.WriteString(sh.in, "exit\r")
	if err := sh.s.Wait(); err != nil {
		t.Fatalf("shell exit: %v", err)
	}
	c.Close()
	ended := e.waitEvent(audit.TSessionEnded)

	// audit trail
	exec := e.events(audit.TExec)
	if len(exec) != 2 || exec[0].Data["command"] != "echo hello ferret" || exec[0].Subject.Login != "root" {
		t.Fatalf("exec events: %+v", exec)
	}
	started := e.events(audit.TSessionStarted)
	if len(started) != 1 || started[0].Data["via"] != core.ViaDirect || started[0].Actor.Name != "alice" || started[0].Actor.Auth != core.AuthPublicKey {
		t.Fatalf("session.started: %+v", started)
	}
	if ended.Session != started[0].Session {
		t.Fatal("session id mismatch")
	}
	if len(e.events(audit.TAuthSuccess)) != 1 || len(e.events(audit.TCertIssued)) != 1 {
		t.Fatalf("events:\n%s", e.dumpEvents())
	}
	// target certificate: principals=[login], KeyId=session id, extensions per policy
	certs := e.target.Certs()
	if len(certs) != 1 || certs[0].KeyId != started[0].Session || certs[0].ValidPrincipals[0] != "root" {
		t.Fatalf("target cert: %+v", certs)
	}
	if _, ok := certs[0].Extensions["permit-pty"]; !ok {
		t.Fatal("permit-pty missing")
	}
	if _, ok := certs[0].Extensions["permit-agent-forwarding"]; ok {
		t.Fatal("agent forwarding must not be permitted")
	}
	// recording
	rec := e.rec.last()
	if !strings.Contains(rec.output(), "hello ferret") || !strings.Contains(rec.output(), "welcome root") || !rec.closed {
		t.Fatalf("recording output %q closed=%v", rec.output(), rec.closed)
	}
	if len(rec.resizes) == 0 || rec.resizes[0] != [2]int{120, 40} {
		t.Fatalf("resizes %v", rec.resizes)
	}
	// session row
	s, err := e.st.GetSession(e.ctx, started[0].Session)
	if err != nil || s.EndedAt == nil || s.UserName != "alice" || s.TargetName != "db01" || s.Login != "root" || s.RecordingID != rec.id {
		t.Fatalf("session row %+v %v", s, err)
	}
	if _, ok := e.reg.Get(s.ID); ok {
		t.Fatal("session still registered")
	}
}

func TestDefaultLoginAndBanner(t *testing.T) {
	e := newEnv(t)
	var banner string
	cfg := e.clientConfig("db01", ssh.PublicKeys(e.aliceKey))
	cfg.BannerCallback = func(m string) error { banner = m; return nil }
	c, err := ssh.Dial("tcp", e.addr, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if !strings.Contains(banner, "recorded") {
		t.Fatalf("banner %q", banner)
	}
	if r := run(t, c, "echo x"); r.stdout != "x\n" {
		t.Fatalf("%+v", r)
	}
	if got := e.target.Certs()[0].ValidPrincipals[0]; got != "root" {
		t.Fatalf("default login %q", got)
	}
}

func TestUnknownKeyAndInvalidUsername(t *testing.T) {
	e := newEnv(t)
	if _, err := e.dial("root@db01", ssh.PublicKeys(newSigner(t))); err == nil {
		t.Fatal("unknown key accepted")
	}
	f := e.waitEvent(audit.TAuthFailure)
	if f.Data["reason"] != "no accepted credentials" {
		t.Fatalf("failure %+v", f)
	}
	if _, err := e.dial("root@db01@x", ssh.PublicKeys(e.aliceKey)); err == nil {
		t.Fatal("invalid user name accepted")
	}
	// access denied for a login the policy does not allow
	c := e.mustDial("admin@db01", ssh.PublicKeys(e.aliceKey))
	r := run(t, c, "echo x")
	if r.code != 1 || !strings.Contains(r.stderr, "access to admin@db01 denied") {
		t.Fatalf("%+v", r)
	}
	if len(e.events(audit.TPolicyDecision)) == 0 {
		t.Fatal("no policy.decision event")
	}
}

func TestJumpInterception(t *testing.T) {
	e := newEnv(t)
	outer := e.mustDial("alice", ssh.PublicKeys(e.aliceKey))

	// plain forwarding on a pure jump connection is refused
	if _, err := outer.Dial("tcp", e.echo); err == nil {
		t.Fatal("direct-tcpip without target allowed")
	}
	conn, err := outer.Dial("tcp", "db01.ferret:22")
	if err != nil {
		t.Fatal(err)
	}
	checker := &ssh.CertChecker{IsHostAuthority: func(k ssh.PublicKey, _ string) bool { return e.ca.IsHostAuthority(k) }}
	cfg := &ssh.ClientConfig{
		User: "root", HostKeyCallback: checker.CheckHostKey, Timeout: 10 * time.Second,
		HostKeyAlgorithms: []string{ssh.CertAlgoED25519v01},
	}
	sc, chans, reqs, err := ssh.NewClientConn(conn, "db01.ferret:22", cfg)
	if err != nil {
		t.Fatalf("inner handshake: %v", err)
	}
	inner := ssh.NewClient(sc, chans, reqs)
	defer inner.Close()
	if r := run(t, inner, "echo via jump"); r.stdout != "via jump\n" {
		t.Fatalf("%+v", r)
	}
	inner.Close()
	started := e.waitEvent(audit.TSessionStarted)
	if started.Data["via"] != core.ViaJump || started.Subject.Name != "db01" || started.Subject.Login != "root" {
		t.Fatalf("%+v", started)
	}
	e.waitEvent(audit.TSessionEnded)

	// a host certificate for another name must not validate
	conn2, err := outer.Dial("tcp", "db01.ferret:22")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := ssh.NewClientConn(conn2, "cobalt.ferret:22", cfg); err == nil {
		t.Fatal("host cert accepted for wrong name")
	}
	// unknown target via jump: banner + refusal
	conn3, err := outer.Dial("tcp", "nope.ferret:22")
	if err != nil {
		t.Fatal(err)
	}
	var banner string
	cfg3 := *cfg
	cfg3.BannerCallback = func(m string) error { banner = m; return nil }
	if _, _, _, err := ssh.NewClientConn(conn3, "nope.ferret:22", &cfg3); err == nil {
		t.Fatal("unknown target accepted")
	}
	if !strings.Contains(banner, "unknown target") {
		t.Fatalf("banner %q", banner)
	}
	// no shell on a pure jump connection
	r := run(t, outer, "echo x")
	if r.code != 1 || !strings.Contains(r.stderr, "no target") {
		t.Fatalf("%+v", r)
	}
}

func TestSFTPEvents(t *testing.T) {
	e := newEnv(t)
	c := e.mustDial("root@db01", ssh.PublicKeys(e.aliceKey))
	cl := newSFTPClient(t, c)
	f, err := cl.Create("hello.txt")
	if err != nil {
		t.Fatal(err)
	}
	f.Write([]byte("hello sftp"))
	f.Close()
	rf, err := cl.Open("hello.txt")
	if err != nil {
		t.Fatal(err)
	}
	data, _ := io.ReadAll(rf)
	rf.Close()
	if string(data) != "hello sftp" {
		t.Fatalf("read %q", data)
	}
	if err := cl.Mkdir("dir"); err != nil {
		t.Fatal(err)
	}
	if err := cl.Rename("hello.txt", "dir/moved.txt"); err != nil {
		t.Fatal(err)
	}
	if err := cl.Remove("dir/moved.txt"); err != nil {
		t.Fatal(err)
	}
	if err := cl.RemoveDirectory("dir"); err != nil {
		t.Fatal(err)
	}
	cl.Close()
	c.Close()
	e.waitEvent(audit.TSessionEnded)
	ops := map[string]audit.Event{}
	for _, ev := range e.events(audit.TSFTPOp) {
		ops[ev.Data["op"].(string)] = ev
	}
	w, r := ops["write"], ops["read"]
	if w.Data["path"] != "hello.txt" || w.Data["bytes_written"] != int64(10) || w.Data["sha256"] != r.Data["sha256"] || w.Data["sha256"] == nil {
		t.Fatalf("write %+v read %+v", w, r)
	}
	for _, op := range []string{"mkdir", "rename", "remove", "rmdir"} {
		if ops[op].Outcome != audit.OutcomeSuccess {
			t.Errorf("%s missing: %+v", op, ops[op])
		}
	}
	if ops["rename"].Data["target"] != "dir/moved.txt" {
		t.Fatalf("rename %+v", ops["rename"])
	}
	if len(e.events(audit.TChannelOpened)) == 0 {
		t.Fatal("no channel.opened for sftp")
	}
}

func TestLocalForward(t *testing.T) {
	e := newEnv(t)
	c := e.mustDial("root@db01", ssh.PublicKeys(e.aliceKey))
	conn, err := c.Dial("tcp", e.echo)
	if err != nil {
		t.Fatal(err)
	}
	io.WriteString(conn, "ping")
	buf := make([]byte, 4)
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("echo %q %v", buf, err)
	}
	conn.Close()
	closed := e.waitEvent(audit.TForwardClosed)
	if closed.Data["dest"] != e.echo || closed.Data["bytes_out"] != int64(4) || closed.Data["bytes_in"] != int64(4) {
		t.Fatalf("%+v", closed)
	}
	// destination not covered by the policy
	if _, err := c.Dial("tcp", "127.0.0.1:1"); err == nil {
		t.Fatal("forward to unlisted destination allowed")
	}
	denied := e.waitEvent(audit.TChannelDenied)
	if denied.Data["kind"] != "local_forward" || denied.Data["dest"] != "127.0.0.1:1" {
		t.Fatalf("%+v", denied)
	}
}

func TestRemoteForward(t *testing.T) {
	e := newEnv(t)
	c := e.mustDial("root@db01", ssh.PublicKeys(e.aliceKey))
	ln, err := c.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			a, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(a, a); a.Close() }()
		}
	}()
	// connect on the target side (the fake target listens on 127.0.0.1)
	tc, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	io.WriteString(tc, "pong")
	buf := make([]byte, 4)
	if _, err := io.ReadFull(tc, buf); err != nil || string(buf) != "pong" {
		t.Fatalf("%q %v", buf, err)
	}
	tc.Close()
	ln.Close()
	opened := e.waitEvent(audit.TForwardOpened)
	if opened.Data["kind"] != "remote" {
		t.Fatalf("%+v", opened)
	}
	e.waitEvent(audit.TForwardClosed)

	e.updatePolicy(func(p *core.Policy) { p.Permissions.RemoteForward = false })
	if _, err := c.Listen("tcp", "127.0.0.1:0"); err == nil {
		t.Fatal("remote forward allowed by policy that forbids it")
	}
}

func TestX11AndAgentDenied(t *testing.T) {
	e := newEnv(t)
	c := e.mustDial("root@db01", ssh.PublicKeys(e.aliceKey))
	s, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	ok, err := s.SendRequest("x11-req", true, ssh.Marshal(struct {
		Single bool
		Proto  string
		Cookie string
		Screen uint32
	}{false, "MIT-MAGIC-COOKIE-1", "00", 0}))
	if err != nil || ok {
		t.Fatalf("x11-req accepted: %v %v", ok, err)
	}
	ok, _ = s.SendRequest("auth-agent-req@openssh.com", true, nil)
	if ok {
		t.Fatal("agent forwarding accepted")
	}
	s.Close()
	kinds := map[string]bool{}
	for _, ev := range e.events(audit.TChannelDenied) {
		kinds[ev.Data["kind"].(string)] = true
	}
	if !kinds["x11"] || !kinds["agent"] {
		t.Fatalf("denials %v", kinds)
	}
	for _, r := range e.target.Requests() {
		if r == "x11-req" || r == "auth-agent-req@openssh.com" {
			t.Fatalf("%s reached the target", r)
		}
	}
	// an x11 channel opened by the client is refused as well
	if _, _, err := c.OpenChannel("x11", nil); err == nil {
		t.Fatal("x11 channel accepted")
	}
}

func TestHostKeyMismatchRefused(t *testing.T) {
	e := newEnv(t)
	e.db01.HostKeyPins = []string{"SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}
	if err := e.st.UpdateTarget(e.ctx, e.db01); err != nil {
		t.Fatal(err)
	}
	c := e.mustDial("root@db01", ssh.PublicKeys(e.aliceKey))
	r := run(t, c, "echo x")
	if r.code != 1 || !strings.Contains(r.stderr, "host key") {
		t.Fatalf("%+v", r)
	}
	mm := e.waitEvent(audit.THostKeyMismatch)
	if mm.Severity != audit.SevHigh || mm.Data["presented"] != e.target.Fingerprint() {
		t.Fatalf("%+v", mm)
	}
	if len(e.target.Certs()) != 0 {
		t.Fatal("credentials were presented to a mismatching host")
	}
}

func TestTicketLogin(t *testing.T) {
	e := newEnv(t)
	secret := "tk-" + strings.Repeat("a", 20)
	tk := &core.Ticket{SecretHash: hashSecret(secret), TargetID: e.db01.ID, Login: "root", Label: "contractor bob",
		ValidUntil: time.Now().Add(time.Hour), UsesLeft: 1, CreatedBy: e.alice.ID}
	if err := e.st.CreateTicket(e.ctx, tk); err != nil {
		t.Fatal(err)
	}
	auth, prompts := ki(secret)
	c := e.mustDial("root@db01", auth)
	if r := run(t, c, "echo ticket"); r.stdout != "ticket\n" {
		t.Fatalf("%+v", r)
	}
	c.Close()
	if !strings.Contains((*prompts)[0], "ticket code") {
		t.Fatalf("prompt %q", (*prompts)[0])
	}
	used := e.waitEvent(audit.TTicketUsed)
	if used.Subject.ID != tk.ID || used.Actor.Kind != audit.ActorTicket {
		t.Fatalf("%+v", used)
	}
	started := e.waitEvent(audit.TSessionStarted)
	if started.Actor.Kind != audit.ActorTicket || started.Data["policy"] != "ticket:"+tk.ID {
		t.Fatalf("%+v", started)
	}
	for _, ev := range e.snapshot() {
		for _, v := range ev.Data {
			if s, ok := v.(string); ok && strings.Contains(s, secret) {
				t.Fatalf("ticket secret leaked into %s", ev.Type)
			}
		}
	}
	// used up
	auth2, _ := ki(secret)
	if _, err := e.dial("root@db01", auth2); err == nil {
		t.Fatal("used-up ticket accepted")
	}
	// a ticket for db01 cannot be used for another login
	tk2 := &core.Ticket{SecretHash: hashSecret(secret + "2"), TargetID: e.db01.ID, Login: "root", ValidUntil: time.Now().Add(time.Hour), UsesLeft: 3, CreatedBy: e.alice.ID}
	e.st.CreateTicket(e.ctx, tk2)
	auth3, _ := ki(secret + "2")
	if _, err := e.dial("admin@db01", auth3); err == nil {
		t.Fatal("ticket accepted for another login")
	}
	if got, _ := e.st.FindTicketByHash(e.ctx, tk2.SecretHash); got.UsesLeft != 3 {
		t.Fatal("a refused ticket must not lose a use")
	}
}

func TestBrowserLogin(t *testing.T) {
	e := newEnv(t)
	e.appr.decide = func(req core.LoginApprovalRequest) (*core.Identity, error) {
		if req.Purpose != core.ApprovalLogin || req.TargetName != "db01" || req.Login != "root" || req.SourceIP != "127.0.0.1" {
			return nil, errDenied
		}
		return &core.Identity{UserID: e.alice.ID, UserName: "alice", Method: core.AuthOIDC, ACR: "mfa"}, nil
	}
	auth, prompts := ki("")
	c := e.mustDial("root@db01", auth)
	if r := run(t, c, "echo browser"); r.stdout != "browser\n" {
		t.Fatalf("%+v\n%s", r, e.dumpEvents())
	}
	if p := (*prompts)[0]; !strings.Contains(p, "https://ferret.example.com/a/") || !strings.Contains(p, "valid 2 min") {
		t.Fatalf("prompt %q", p)
	}
	succ := e.waitEvent(audit.TAuthSuccess)
	if succ.Actor.ID != e.alice.ID || succ.Actor.Auth != core.AuthBrowser || succ.Actor.ACR != "mfa" {
		t.Fatalf("%+v", succ)
	}
	// denied approval
	e.appr.decide = func(core.LoginApprovalRequest) (*core.Identity, error) { return nil, errDenied }
	auth2, _ := ki("")
	if _, err := e.dial("root@db01", auth2); err == nil {
		t.Fatal("denied approval accepted")
	}
	// browser login disabled by setting: only the ticket prompt, no approval
	n := len(e.appr.requests())
	e.st.SetSetting(e.ctx, "security.browser_login", false)
	auth3, prompts3 := ki("")
	if _, err := e.dial("root@db01", auth3); err == nil {
		t.Fatal("login without approval")
	}
	if len(e.appr.requests()) != n || !strings.Contains((*prompts3)[0], "Ticket code") {
		t.Fatalf("browser login not disabled: %v", *prompts3)
	}
}

func TestDisallowBrowserLogin(t *testing.T) {
	e := newEnv(t)
	e.updatePolicy(func(p *core.Policy) { p.Conditions.DisallowBrowserLogin = true })
	e.appr.decide = func(core.LoginApprovalRequest) (*core.Identity, error) {
		return &core.Identity{UserID: e.alice.ID, UserName: "alice"}, nil
	}
	auth, _ := ki("")
	c := e.mustDial("root@db01", auth)
	r := run(t, c, "echo x")
	if r.code != 1 || !strings.Contains(r.stderr, "does not accept browser logins") {
		t.Fatalf("%+v", r)
	}
}

func TestRequireConfirmStepUp(t *testing.T) {
	e := newEnv(t)
	e.updatePolicy(func(p *core.Policy) { p.Conditions.RequireConfirm = true })
	var confirmReq core.LoginApprovalRequest
	e.appr.decide = func(req core.LoginApprovalRequest) (*core.Identity, error) {
		confirmReq = req
		return &core.Identity{UserID: req.UserID, UserName: "alice"}, nil
	}
	auth, prompts := ki("")
	c := e.mustDial("root@db01", ssh.PublicKeys(e.aliceKey), auth)
	if r := run(t, c, "echo confirmed"); r.stdout != "confirmed\n" {
		t.Fatalf("%+v", r)
	}
	if confirmReq.Purpose != core.ApprovalConfirm || confirmReq.UserID != e.alice.ID || confirmReq.KeyFP == "" {
		t.Fatalf("confirm request %+v", confirmReq)
	}
	if !strings.Contains((*prompts)[0], "requires a confirmation") {
		t.Fatalf("prompt %q", (*prompts)[0])
	}
	// approved by somebody else → refused
	e.appr.decide = func(req core.LoginApprovalRequest) (*core.Identity, error) {
		return &core.Identity{UserID: "u_mallory", UserName: "mallory"}, nil
	}
	auth2, _ := ki("")
	if _, err := e.dial("root@db01", ssh.PublicKeys(e.aliceKey), auth2); err == nil {
		t.Fatal("confirmation by another user accepted")
	}
	// without keyboard-interactive the key alone is not enough
	if _, err := e.dial("root@db01", ssh.PublicKeys(e.aliceKey)); err == nil {
		t.Fatal("step-up skipped")
	}
}

func TestNeedsApprovalMessage(t *testing.T) {
	e := newEnv(t)
	e.updatePolicy(func(p *core.Policy) {
		p.Conditions.RequireApproval = &core.ApprovalSpec{Approvers: core.Subjects{Groups: []string{"db-leads"}}, MaxDuration: core.Duration(4 * time.Hour)}
	})
	c := e.mustDial("root@db01", ssh.PublicKeys(e.aliceKey))
	r := run(t, c, "echo x")
	want := `Access to root@db01 requires approval. Request it with: ferret request db01 --login root --for 2h --reason "…"`
	if r.code != 1 || !strings.Contains(r.stderr, want) || !strings.Contains(r.stderr, "https://ferret.example.com/targets") {
		t.Fatalf("%q", r.stderr)
	}
	d := e.waitEvent(audit.TPolicyDecision)
	if d.Outcome != audit.OutcomeDenied || d.Data["needs_approval"] != true {
		t.Fatalf("%+v", d)
	}
	// with a grant the session starts and grant.used is audited
	g := &core.Grant{UserID: e.alice.ID, TargetID: e.db01.ID, Login: "root", ValidFrom: time.Now().Add(-time.Minute), ValidUntil: time.Now().Add(time.Hour), Source: core.GrantFromRequest}
	if err := e.st.CreateGrant(e.ctx, g); err != nil {
		t.Fatal(err)
	}
	c2 := e.mustDial("root@db01", ssh.PublicKeys(e.aliceKey))
	if r := run(t, c2, "echo granted"); r.stdout != "granted\n" {
		t.Fatalf("%+v", r)
	}
	if u := e.waitEvent(audit.TGrantUsed); u.Data["grant"] != g.ID {
		t.Fatalf("%+v", u)
	}
}

func TestAuditDeliveryGate(t *testing.T) {
	e := newEnv(t)
	e.updatePolicy(func(p *core.Policy) { p.Conditions.RequireAuditDelivery = true })
	e.delivery.ok.Store(false)
	c := e.mustDial("root@db01", ssh.PublicKeys(e.aliceKey))
	if r := run(t, c, "echo x"); r.code != 1 || !strings.Contains(r.stderr, "audit delivery") {
		t.Fatalf("%+v", r)
	}
	e.delivery.ok.Store(true)
	c2 := e.mustDial("root@db01", ssh.PublicKeys(e.aliceKey))
	if r := run(t, c2, "echo x"); r.stdout != "x\n" {
		t.Fatalf("%+v", r)
	}
}

func TestIdleTimeout(t *testing.T) {
	e := newEnv(t)
	e.updatePolicy(func(p *core.Policy) { p.Conditions.IdleTimeout = core.Duration(300 * time.Millisecond) })
	c := e.mustDial("root@db01", ssh.PublicKeys(e.aliceKey))
	sh := openShell(t, c)
	waitFor(t, "welcome", func() bool { return strings.Contains(sh.out.String(), "welcome") })
	done := make(chan error, 1)
	go func() { done <- sh.s.Wait() }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("idle session not terminated")
	}
	if !strings.Contains(sh.out.String(), "Session terminated: idle timeout") {
		t.Fatalf("output %q", sh.out.String())
	}
	term := e.waitEvent(audit.TSessionTerminated)
	if term.Data["reason"] != "idle timeout" || term.Data["by"] != "system" {
		t.Fatalf("%+v", term)
	}
}

func TestTerminate(t *testing.T) {
	e := newEnv(t)
	c := e.mustDial("root@db01", ssh.PublicKeys(e.aliceKey))
	sh := openShell(t, c)
	waitFor(t, "welcome", func() bool { return strings.Contains(sh.out.String(), "welcome") })
	started := e.waitEvent(audit.TSessionStarted)
	live, ok := e.reg.Get(started.Session)
	if !ok || live.Info().UserName != "alice" {
		t.Fatal("session not registered")
	}
	out, cancel := live.Subscribe()
	defer cancel()
	io.WriteString(sh.in, "watched\r")
	select {
	case b := <-out:
		if len(b) == 0 {
			t.Fatal("empty live output")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no live output")
	}
	if err := live.Terminate("maintenance by admin"); err != nil {
		t.Fatal(err)
	}
	sh.s.Wait()
	if !strings.Contains(sh.out.String(), "Session terminated: maintenance by admin") {
		t.Fatalf("output %q", sh.out.String())
	}
	ended := e.waitEvent(audit.TSessionEnded)
	if ended.Data["terminated"] != true || !strings.Contains(ended.Data["reason"].(string), "maintenance") {
		t.Fatalf("%+v", ended)
	}
	s, _ := e.st.GetSession(e.ctx, started.Session)
	if s.EndedAt == nil {
		t.Fatal("session row not ended")
	}
}

func TestRecorderFailureEndsSession(t *testing.T) {
	e := newEnv(t)
	c := e.mustDial("root@db01", ssh.PublicKeys(e.aliceKey))
	e.rec.failOut.Store(true)
	run(t, c, "echo fail-closed")
	term := e.waitEvent(audit.TSessionTerminated)
	if term.Data["reason"] != "recording failure" {
		t.Fatalf("%+v", term)
	}
	waitFor(t, "connection closed", func() bool {
		_, _, err := c.SendRequest("keepalive@openssh.com", true, nil)
		return err != nil
	})
}

func TestAuditFailureFailsClosed(t *testing.T) {
	e := newEnv(t)
	e.aud.setFail(errDenied)
	if _, err := e.dial("root@db01", ssh.PublicKeys(e.aliceKey)); err == nil {
		t.Fatal("login succeeded although auth.success could not be audited")
	}
}

func TestRateLimit(t *testing.T) {
	e := newEnv(t, withLimits(Limits{IPFailures: 3, Lockout: time.Minute}))
	for i := 0; i < 3; i++ {
		e.dial("root@db01", ssh.PublicKeys(newSigner(t)))
	}
	if _, err := e.dial("root@db01", ssh.PublicKeys(e.aliceKey)); err == nil {
		t.Fatal("locked out IP could still log in")
	}
	var limited bool
	for _, ev := range e.events(audit.TAuthFailure) {
		if ev.Data["reason"] == "rate limited" {
			limited = true
		}
	}
	if !limited {
		t.Fatalf("no rate limit event:\n%s", e.dumpEvents())
	}
}

func TestKeyRestrictions(t *testing.T) {
	e := newEnv(t)
	past := time.Now().Add(-time.Hour)
	old := time.Now().Add(-40 * 24 * time.Hour)
	expired, stale := newSigner(t), newSigner(t)
	e.addKey(e.alice, expired, func(k *core.SSHKey) { k.ExpiresAt = &past })
	e.addKey(e.alice, stale, func(k *core.SSHKey) { k.SSOFreshnessDays = 30 })
	e.alice.LastSSOAt = &old
	e.st.UpdateUser(e.ctx, e.alice)
	if _, err := e.dial("root@db01", ssh.PublicKeys(expired)); err == nil {
		t.Fatal("expired key accepted")
	}
	var banner string
	cfg := e.clientConfig("root@db01", ssh.PublicKeys(stale))
	cfg.BannerCallback = func(m string) error { banner += m; return nil }
	if _, err := ssh.Dial("tcp", e.addr, cfg); err == nil {
		t.Fatal("key without fresh SSO accepted")
	}
	if !strings.Contains(banner, "SSO login within the last 30 days") {
		t.Fatalf("banner %q", banner)
	}
	now := time.Now()
	e.alice.LastSSOAt = &now
	e.st.UpdateUser(e.ctx, e.alice)
	c := e.mustDial("root@db01", ssh.PublicKeys(stale))
	c.Close()
	// disabled user
	e.alice.Status = core.UserDisabled
	e.st.UpdateUser(e.ctx, e.alice)
	if _, err := e.dial("root@db01", ssh.PublicKeys(e.aliceKey)); err == nil {
		t.Fatal("disabled user accepted")
	}
	var reasons []string
	for _, ev := range e.events(audit.TAuthFailure) {
		reasons = append(reasons, ev.Data["reason"].(string))
	}
	joined := strings.Join(reasons, ",")
	for _, want := range []string{"key expired", "SSO login", "user disabled"} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing failure %q in %v", want, reasons)
		}
	}
}

func TestUserCertificate(t *testing.T) {
	e := newEnv(t)
	key := newSigner(t)
	id := &core.Identity{UserID: e.alice.ID, UserName: "alice", ACR: "mfa", AMR: []string{"pwd", "otp"}}
	cert, err := e.ca.IssueUserCert(e.ctx, id, key.PublicKey(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	cs, _ := ssh.NewCertSigner(cert, key)
	c := e.mustDial("root@db01", ssh.PublicKeys(cs))
	if r := run(t, c, "echo cert"); r.stdout != "cert\n" {
		t.Fatalf("%+v", r)
	}
	c.Close()
	succ := e.waitEvent(audit.TAuthSuccess)
	if succ.Actor.Auth != core.AuthCert || succ.Actor.ACR != "mfa" || succ.Data["cert_serial"] == nil {
		t.Fatalf("%+v", succ)
	}
	if _, err := e.ca.RevokeUser(e.ctx, e.alice.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.dial("root@db01", ssh.PublicKeys(cs)); err == nil {
		t.Fatal("revoked certificate accepted")
	}
	// a certificate from a foreign CA is just an unknown key
	foreign := newSigner(t)
	fc := &ssh.Certificate{Key: key.PublicKey(), CertType: ssh.UserCert, KeyId: e.alice.ID + ":1", Serial: 1,
		ValidPrincipals: []string{e.alice.ID}, ValidBefore: ssh.CertTimeInfinity}
	fc.SignCert(rand.Reader, foreign)
	fcs, _ := ssh.NewCertSigner(fc, key)
	if _, err := e.dial("root@db01", ssh.PublicKeys(fcs)); err == nil {
		t.Fatal("foreign certificate accepted")
	}
}

func TestPicker(t *testing.T) {
	e := newEnv(t)
	cobalt := e.target.CoreTarget("cobalt") // no policy → not listed
	e.st.CreateTarget(e.ctx, cobalt)
	c := e.mustDial("alice", ssh.PublicKeys(e.aliceKey))
	sh := openShell(t, c)
	waitFor(t, "menu", func() bool { return strings.Contains(sh.out.String(), "Enter a number") })
	if strings.Contains(sh.out.String(), "cobalt") || !strings.Contains(sh.out.String(), "db01") {
		t.Fatalf("menu %q", sh.out.String())
	}
	io.WriteString(sh.in, "1\r")
	waitFor(t, "target shell", func() bool { return strings.Contains(sh.out.String(), "welcome root") })
	io.WriteString(sh.in, "picked\r")
	waitFor(t, "echo", func() bool { return strings.Contains(sh.out.String(), "echo: picked") })
	io.WriteString(sh.in, "exit\r")
	sh.s.Wait()
	started := e.waitEvent(audit.TSessionStarted)
	if started.Subject.Name != "db01" {
		t.Fatalf("%+v", started)
	}
	e.waitEvent(audit.TSessionEnded)
}

func TestOpenTerminal(t *testing.T) {
	e := newEnv(t)
	id, err := e.st.IdentityFor(e.ctx, e.alice, core.AuthOIDC)
	if err != nil {
		t.Fatal(err)
	}
	term, err := e.srv.OpenTerminal(e.ctx, id, "db01", "", 100, 30)
	if err != nil {
		t.Fatal(err)
	}
	buf := &syncBuffer{}
	go io.Copy(buf, term)
	waitFor(t, "welcome", func() bool { return strings.Contains(buf.String(), "welcome root") })
	term.Write([]byte("web\r"))
	waitFor(t, "echo", func() bool { return strings.Contains(buf.String(), "echo: web") })
	if err := term.Resize(90, 20); err != nil {
		t.Fatal(err)
	}
	term.Close()
	ended := e.waitEvent(audit.TSessionEnded)
	if ended.Session != term.SessionID() {
		t.Fatal("session id")
	}
	if st := e.events(audit.TSessionStarted); st[0].Data["via"] != core.ViaWeb {
		t.Fatalf("%+v", st[0])
	}
	if _, err := e.srv.OpenTerminal(e.ctx, id, "db01", "admin", 80, 24); err == nil {
		t.Fatal("web terminal with forbidden login")
	}
}

func TestTestTarget(t *testing.T) {
	e := newEnv(t)
	tt, err := e.srv.TestTarget(context.Background(), e.db01)
	if err != nil {
		t.Fatal(err)
	}
	if !tt.Reachable || !tt.Pinned || tt.Fingerprint != e.target.Fingerprint() || !strings.HasPrefix(tt.Randomart, "+--[ED25519 256]--+") {
		t.Fatalf("%+v", tt)
	}
	ok, err := e.srv.TestTargetLogin(context.Background(), e.db01, "root")
	if err != nil || ok.AuthOK == nil || !*ok.AuthOK {
		t.Fatalf("%+v %v", ok, err)
	}
}

func TestHostKeyFile(t *testing.T) {
	e := newEnv(t)
	// restarting with the same data dir keeps the host key
	k, err := loadOrCreateHostKey(e.cfg.Path(HostKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	if ssh.FingerprintSHA256(k.PublicKey()) != ssh.FingerprintSHA256(e.srv.HostPublicKey()) {
		t.Fatal("host key changed")
	}
}

func TestLegacySCP(t *testing.T) {
	e := newEnv(t)
	c := e.mustDial("root@db01", ssh.PublicKeys(e.aliceKey))
	s, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	in, _ := s.StdinPipe()
	out, _ := s.StdoutPipe()
	if err := s.Start("scp -t /tmp"); err != nil {
		t.Fatal(err)
	}
	ack := func() {
		b := make([]byte, 1)
		if _, err := io.ReadFull(out, b); err != nil || b[0] != 0 {
			t.Fatalf("ack %v %v", b, err)
		}
	}
	ack()
	io.WriteString(in, "C0644 5 a.txt\n")
	ack()
	io.WriteString(in, "hello\x00")
	ack()
	in.Close()
	s.Wait()
	var found bool
	for _, ev := range e.events(audit.TSFTPOp) {
		if ev.Data["protocol"] == "scp" && ev.Data["path"] == "a.txt" && ev.Data["bytes"] == int64(5) && ev.Data["op"] == "upload" {
			found = true
		}
	}
	if !found {
		t.Fatalf("no scp event:\n%s", e.dumpEvents())
	}
	ex := e.waitEvent(audit.TExec)
	if scp, _ := ex.Data["scp"].(map[string]any); scp["direction"] != "upload" {
		t.Fatalf("%+v", ex)
	}
}

func TestProxyProtocol(t *testing.T) {
	e := newEnv(t, func(e *env, o *Options) {
		o.Config.Listen.ProxyProtocol = true
		o.Config.Listen.TrustedProxies = []string{"127.0.0.1/32"}
	})
	conn, err := net.Dial("tcp", e.addr)
	if err != nil {
		t.Fatal(err)
	}
	hdr := append([]byte("\r\n\r\n\x00\r\nQUIT\n"), 0x21, 0x11, 0, 12, 203, 0, 113, 9, 192, 0, 2, 1, 0x30, 0x39, 0, 22)
	conn.Write(hdr)
	sc, chans, reqs, err := ssh.NewClientConn(conn, e.addr, e.clientConfig("root@db01", ssh.PublicKeys(e.aliceKey)))
	if err != nil {
		t.Fatal(err)
	}
	c := ssh.NewClient(sc, chans, reqs)
	defer c.Close()
	run(t, c, "echo x")
	if ev := e.waitEvent(audit.TAuthSuccess); ev.Actor.IP != "203.0.113.9" {
		t.Fatalf("client IP from PROXY header not used: %+v", ev.Actor)
	}
	// a connection without the header from a trusted proxy is refused
	if _, err := e.dial("root@db01", ssh.PublicKeys(e.aliceKey)); err == nil {
		t.Fatal("missing PROXY header accepted")
	}
}

func TestJumpRequireConfirm(t *testing.T) {
	e := newEnv(t)
	e.updatePolicy(func(p *core.Policy) { p.Conditions.RequireConfirm = true })
	var confirms int
	e.appr.decide = func(req core.LoginApprovalRequest) (*core.Identity, error) {
		if req.Purpose != core.ApprovalConfirm || req.Via != core.ViaJump {
			return nil, errDenied
		}
		confirms++
		return &core.Identity{UserID: req.UserID}, nil
	}
	outer := e.mustDial("alice", ssh.PublicKeys(e.aliceKey))
	conn, err := outer.Dial("tcp", "db01.ferret:22")
	if err != nil {
		t.Fatal(err)
	}
	auth, _ := ki("")
	checker := &ssh.CertChecker{IsHostAuthority: func(k ssh.PublicKey, _ string) bool { return e.ca.IsHostAuthority(k) }}
	cfg := &ssh.ClientConfig{User: "root", Auth: []ssh.AuthMethod{auth}, HostKeyCallback: checker.CheckHostKey, Timeout: 10 * time.Second}
	sc, chans, reqs, err := ssh.NewClientConn(conn, "db01.ferret:22", cfg)
	if err != nil {
		t.Fatalf("inner: %v", err)
	}
	inner := ssh.NewClient(sc, chans, reqs)
	defer inner.Close()
	if r := run(t, inner, "echo confirmed jump"); r.stdout != "confirmed jump\n" || confirms != 1 {
		t.Fatalf("%+v confirms=%d", r, confirms)
	}
}
