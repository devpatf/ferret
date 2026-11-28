package sshd

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"github.com/devpatf/ferret/internal/audit"
	"github.com/devpatf/ferret/internal/ca"
	"github.com/devpatf/ferret/internal/config"
	"github.com/devpatf/ferret/internal/connector/connectortest"
	"github.com/devpatf/ferret/internal/core"
	"github.com/devpatf/ferret/internal/ids"
	"github.com/devpatf/ferret/internal/policy"
	"github.com/devpatf/ferret/internal/secrets"
	"github.com/devpatf/ferret/internal/sessions"
	"github.com/devpatf/ferret/internal/store"
)

// ---------- fake recorder ----------

type fakeRecorder struct {
	mu      sync.Mutex
	recs    []*fakeRec
	failOut atomic.Bool
}

type recEvent struct {
	kind string
	data map[string]any
}

type fakeRec struct {
	r       *fakeRecorder
	id      string
	meta    core.SessionMeta
	mu      sync.Mutex
	out, in bytes.Buffer
	events  []recEvent
	resizes [][2]int
	closed  bool
}

func (f *fakeRecorder) Start(_ context.Context, meta core.SessionMeta) (core.Recording, error) {
	r := &fakeRec{r: f, id: ids.New(ids.Recording), meta: meta}
	f.mu.Lock()
	f.recs = append(f.recs, r)
	f.mu.Unlock()
	return r, nil
}

func (f *fakeRecorder) last() *fakeRec {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.recs) == 0 {
		return nil
	}
	return f.recs[len(f.recs)-1]
}

func (r *fakeRec) ID() string { return r.id }
func (r *fakeRec) Output(p []byte) error {
	if r.r.failOut.Load() {
		return errors.New("disk full")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.out.Write(p)
	return nil
}
func (r *fakeRec) Input(p []byte) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.in.Write(p)
	return nil
}
func (r *fakeRec) Resize(c, rows int) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.resizes = append(r.resizes, [2]int{c, rows})
	return nil
}
func (r *fakeRec) Event(kind string, data map[string]any) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, recEvent{kind, data})
	return nil
}
func (r *fakeRec) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.closed = true
	return nil
}
func (r *fakeRec) output() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.out.String()
}

// ---------- fake approvals ----------

type fakeApprovals struct {
	mu       sync.Mutex
	reqs     []core.LoginApprovalRequest
	canceled []string
	// decide returns the approving identity (or an error) for a request.
	decide func(core.LoginApprovalRequest) (*core.Identity, error)
	byID   map[string]core.LoginApprovalRequest
}

func (f *fakeApprovals) Begin(_ context.Context, req core.LoginApprovalRequest) (*core.LoginApproval, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.byID == nil {
		f.byID = map[string]core.LoginApprovalRequest{}
	}
	id := ids.New(ids.Approval)
	f.reqs = append(f.reqs, req)
	f.byID[id] = req
	code := ids.Code(2)
	return &core.LoginApproval{ID: id, Code: code, URL: "https://ferret.example.com/a/" + code, ExpiresAt: time.Now().Add(config.BrowserApprovalTTL)}, nil
}

func (f *fakeApprovals) Wait(ctx context.Context, id string) (*core.Identity, error) {
	f.mu.Lock()
	req, ok := f.byID[id]
	decide := f.decide
	f.mu.Unlock()
	if !ok || decide == nil {
		return nil, errors.New("unknown approval")
	}
	return decide(req)
}

func (f *fakeApprovals) Cancel(id string) {
	f.mu.Lock()
	f.canceled = append(f.canceled, id)
	f.mu.Unlock()
}

func (f *fakeApprovals) requests() []core.LoginApprovalRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]core.LoginApprovalRequest(nil), f.reqs...)
}

// ---------- environment ----------

type env struct {
	t        *testing.T
	ctx      context.Context
	st       *store.Store
	ca       *ca.Authority
	box      *secrets.Box
	aud      *lockedAudit
	rec      *fakeRecorder
	reg      *sessions.Registry
	appr     *fakeApprovals
	srv      *Server
	addr     string
	cfg      *config.Config
	target   *connectortest.Target
	db01     *core.Target
	alice    *core.User
	aliceKey ssh.Signer
	policy   *core.Policy
	echo     string
	sftpRoot string
	delivery *gate
}

type gate struct{ ok atomic.Bool }

func (g *gate) DeliveryHealthy() bool { return g.ok.Load() }

type envOpt func(*env, *Options)

func withLimits(l Limits) envOpt { return func(_ *env, o *Options) { o.Limits = l } }

func newEnv(t *testing.T, opts ...envOpt) *env {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	dir := t.TempDir()
	st, err := store.OpenState(ctx, filepath.Join(dir, "ferret.db"))
	if err != nil {
		t.Fatal(err)
	}
	box, _ := secrets.New(bytes.Repeat([]byte{7}, 32))
	authority, err := ca.Open(ctx, st, box, st)
	if err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, ctx: ctx, st: st, ca: authority, box: box, aud: &lockedAudit{}, rec: &fakeRecorder{},
		reg: sessions.NewRegistry(), appr: &fakeApprovals{}, delivery: &gate{}}
	e.delivery.ok.Store(true)
	e.sftpRoot = t.TempDir()
	e.target = connectortest.Start(t, connectortest.Options{TrustedCA: authority.TargetCAPublicKey(), SFTPRoot: e.sftpRoot})
	e.echo = connectortest.StartEcho(t)
	e.db01 = e.target.CoreTarget("db01")
	if err := st.CreateTarget(ctx, e.db01); err != nil {
		t.Fatal(err)
	}
	e.alice = &core.User{Name: "alice", Email: "alice@example.com"}
	if err := st.CreateUser(ctx, e.alice); err != nil {
		t.Fatal(err)
	}
	e.aliceKey = newSigner(t)
	e.addKey(e.alice, e.aliceKey, nil)
	_, echoPort, _ := net.SplitHostPort(e.echo)
	e.policy = &core.Policy{
		Name: "alice-db01", Priority: 10, Effect: core.EffectAllow, Enabled: true,
		Subjects: core.Subjects{Users: []string{"alice"}}, Targets: core.TargetSelector{Names: []string{"db01"}},
		Logins:      []string{"root", "$user"},
		Permissions: core.Permissions{Shell: true, Exec: true, SFTP: true, LocalForward: []string{"127.0.0.1:" + echoPort}, RemoteForward: true},
		Recording:   core.RecordingSpec{Mode: core.RecordFull, CaptureExecOutput: 1 << 20},
	}
	if err := st.CreatePolicy(ctx, e.policy); err != nil {
		t.Fatal(err)
	}
	e.cfg = &config.Config{
		PublicURL: "https://ferret.example.com", SSHPublicHost: "127.0.0.1:2222", DataDir: dir, JumpSuffix: ".ferret",
		Listen: config.Listen{SSH: "127.0.0.1:2222"}, Banner: "This session is recorded and audited by Ferret.\n",
	}
	o := Options{
		Config: e.cfg, Store: st, Authz: policy.New(st), Audit: e.aud, Delivery: e.delivery, Recorder: e.rec,
		Registry: e.reg, CA: authority, Approvals: e.appr, Box: box,
	}
	for _, opt := range opts {
		opt(e, &o)
	}
	srv, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	e.srv = srv
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	e.addr = ln.Addr().String()
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := srv.Serve(ctx, ln); err != nil {
			t.Errorf("serve: %v", err)
		}
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Error("server did not shut down")
		}
		st.Close()
	})
	return e
}

func newSigner(t *testing.T) ssh.Signer {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func (e *env) addKey(u *core.User, s ssh.Signer, mod func(*core.SSHKey)) {
	k := &core.SSHKey{UserID: u.ID, Fingerprint: ssh.FingerprintSHA256(s.PublicKey()), PublicKey: string(ssh.MarshalAuthorizedKey(s.PublicKey()))}
	if mod != nil {
		mod(k)
	}
	if err := e.st.AddSSHKey(e.ctx, k); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) updatePolicy(mod func(p *core.Policy)) {
	mod(e.policy)
	if err := e.st.UpdatePolicy(e.ctx, e.policy); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) clientConfig(user string, auth ...ssh.AuthMethod) *ssh.ClientConfig {
	checker := &ssh.CertChecker{
		IsHostAuthority: func(k ssh.PublicKey, _ string) bool { return e.ca.IsHostAuthority(k) },
		HostKeyFallback: ssh.FixedHostKey(e.srv.HostPublicKey()),
	}
	return &ssh.ClientConfig{User: user, Auth: auth, HostKeyCallback: checker.CheckHostKey, Timeout: 10 * time.Second}
}

func (e *env) dial(user string, auth ...ssh.AuthMethod) (*ssh.Client, error) {
	return ssh.Dial("tcp", e.addr, e.clientConfig(user, auth...))
}

func (e *env) mustDial(user string, auth ...ssh.AuthMethod) *ssh.Client {
	e.t.Helper()
	c, err := e.dial(user, auth...)
	if err != nil {
		e.t.Fatalf("dial %s: %v", user, err)
	}
	e.t.Cleanup(func() { c.Close() })
	return c
}

type result struct {
	stdout, stderr string
	code           int
}

func run(t *testing.T, c *ssh.Client, cmd string) result {
	t.Helper()
	s, err := c.NewSession()
	if err != nil {
		t.Fatalf("new session: %v", err)
	}
	defer s.Close()
	var out, errb bytes.Buffer
	s.Stdout, s.Stderr = &out, &errb
	err = s.Run(cmd)
	code := 0
	var ee *ssh.ExitError
	switch {
	case errors.As(err, &ee):
		code = ee.ExitStatus()
	case err != nil:
		code = -1
		t.Logf("run %q: %v", cmd, err)
	}
	return result{out.String(), errb.String(), code}
}

// shell opens an interactive PTY shell and returns stdin and a reader of combined output.
type shellSession struct {
	s   *ssh.Session
	in  io.WriteCloser
	out *syncBuffer
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

func openShell(t *testing.T, c *ssh.Client) *shellSession {
	t.Helper()
	s, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.RequestPty("xterm", 40, 120, ssh.TerminalModes{}); err != nil {
		t.Fatal(err)
	}
	in, err := s.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out := &syncBuffer{}
	s.Stdout, s.Stderr = out, out
	if err := s.Shell(); err != nil {
		t.Fatal(err)
	}
	return &shellSession{s: s, in: in, out: out}
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for %s", what)
}

func (e *env) events(typ string) []audit.Event {
	var out []audit.Event
	for _, ev := range e.snapshot() {
		if ev.Type == typ {
			out = append(out, ev)
		}
	}
	return out
}

func (e *env) snapshot() []audit.Event { return e.aud.snapshot() }

// lockedAudit wraps audit.Memory so tests can read the events while the server emits.
type lockedAudit struct {
	mu sync.Mutex
	m  audit.Memory
}

func (l *lockedAudit) Emit(ctx context.Context, ev audit.Event) (audit.Event, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.m.Emit(ctx, ev)
}

func (l *lockedAudit) snapshot() []audit.Event {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]audit.Event(nil), l.m.Events...)
}

func (l *lockedAudit) setFail(err error) {
	l.mu.Lock()
	l.m.Fail = err
	l.mu.Unlock()
}

func (e *env) waitEvent(typ string) audit.Event {
	e.t.Helper()
	var ev audit.Event
	waitFor(e.t, "event "+typ, func() bool {
		evs := e.events(typ)
		if len(evs) > 0 {
			ev = evs[len(evs)-1]
			return true
		}
		return false
	})
	return ev
}

func (e *env) dumpEvents() string {
	var b strings.Builder
	for _, ev := range e.snapshot() {
		fmt.Fprintf(&b, "%s %s %v\n", ev.Type, ev.Outcome, ev.Data)
	}
	return b.String()
}

func ki(answers ...string) (ssh.AuthMethod, *[]string) {
	var instructions []string
	var mu sync.Mutex
	i := 0
	return ssh.KeyboardInteractive(func(name, instruction string, questions []string, echos []bool) ([]string, error) {
		mu.Lock()
		defer mu.Unlock()
		if len(questions) == 0 {
			return nil, nil
		}
		instructions = append(instructions, instruction+"|"+strings.Join(questions, "|"))
		a := ""
		if i < len(answers) {
			a = answers[i]
		}
		i++
		return []string{a}, nil
	}), &instructions
}

var errDenied = errors.New("denied")

func hashSecret(s string) string { return ids.HashSecret(s) }

func newSFTPClient(t *testing.T, c *ssh.Client) *sftp.Client {
	t.Helper()
	cl, err := sftp.NewClient(c)
	if err != nil {
		t.Fatal(err)
	}
	return cl
}
