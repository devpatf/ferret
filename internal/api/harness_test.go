package api

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
	"golang.org/x/crypto/ssh"

	"github.com/devpatf/ferret/internal/audit"
	"github.com/devpatf/ferret/internal/auth"
	"github.com/devpatf/ferret/internal/config"
	"github.com/devpatf/ferret/internal/core"
	"github.com/devpatf/ferret/internal/notify"
	"github.com/devpatf/ferret/internal/secrets"
	"github.com/devpatf/ferret/internal/sessions"
	"github.com/devpatf/ferret/internal/store"
	"github.com/devpatf/ferret/internal/webui"
)

const origin = "https://ferret.example.com"

// ---------- fakes ----------

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time          { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) Advance(d time.Duration) { c.mu.Lock(); c.t = c.t.Add(d); c.mu.Unlock() }

type fakeAudit struct {
	audit.Memory
	mu    sync.Mutex
	subs  []chan audit.Event
	sinks []SinkConfig
}

func (f *fakeAudit) Emit(ctx context.Context, e audit.Event) (audit.Event, error) {
	ev, err := f.Memory.Emit(ctx, e)
	if err == nil {
		f.mu.Lock()
		for _, c := range f.subs {
			select {
			case c <- ev:
			default:
			}
		}
		f.mu.Unlock()
	}
	return ev, err
}
func (f *fakeAudit) DeliveryHealthy() bool { return true }
func (f *fakeAudit) Subscribe() (<-chan audit.Event, func()) {
	c := make(chan audit.Event, 64)
	f.mu.Lock()
	f.subs = append(f.subs, c)
	f.mu.Unlock()
	return c, func() {}
}
func (f *fakeAudit) Get(_ context.Context, seq int64) (*audit.Event, error) {
	for _, e := range f.Events {
		if e.Seq == seq {
			e := e
			return &e, nil
		}
	}
	return nil, store.ErrNotFound
}
func (f *fakeAudit) Query(_ context.Context, fl AuditFilter) ([]audit.Event, string, error) {
	var out []audit.Event
	for _, e := range f.Events {
		if len(fl.Types) > 0 && !contains(fl.Types, e.Type) {
			continue
		}
		out = append(out, e)
	}
	return out, "", nil
}
func (f *fakeAudit) Status(context.Context) (any, error) { return map[string]any{"broken": false}, nil }
func (f *fakeAudit) Verify(context.Context, bool) (any, error) {
	return map[string]any{"ok": true}, nil
}
func (f *fakeAudit) Checkpoints(context.Context, string, int) ([]Checkpoint, string, error) {
	return []Checkpoint{{Seq: 1000, Hash: "abc"}}, "", nil
}
func (f *fakeAudit) Export(_ context.Context, _ ExportOptions, w io.Writer) error {
	_, err := w.Write([]byte("tar"))
	return err
}
func (f *fakeAudit) Sinks(context.Context) (any, error) { return f.sinks, nil }
func (f *fakeAudit) ConfigureSinks(_ context.Context, c []SinkConfig) error {
	f.sinks = c
	return nil
}

func (f *fakeAudit) count(typ string) int {
	n := 0
	for _, t := range f.Types() {
		if t == typ {
			n++
		}
	}
	return n
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

type fakeCA struct {
	signer  ssh.Signer
	serial  uint64
	revoked []string
}

func newFakeCA() *fakeCA {
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	s, _ := ssh.NewSignerFromKey(k)
	return &fakeCA{signer: s}
}
func (c *fakeCA) UserCAPublicKey() ssh.PublicKey   { return c.signer.PublicKey() }
func (c *fakeCA) HostCAPublicKey() ssh.PublicKey   { return c.signer.PublicKey() }
func (c *fakeCA) TargetCAPublicKey() ssh.PublicKey { return c.signer.PublicKey() }
func (c *fakeCA) IssueUserCert(_ context.Context, id *core.Identity, pub ssh.PublicKey, ttl time.Duration) (*ssh.Certificate, error) {
	c.serial++
	cert := &ssh.Certificate{Key: pub, Serial: c.serial, CertType: ssh.UserCert, KeyId: id.UserID, ValidPrincipals: []string{id.UserName},
		ValidAfter: uint64(time.Now().Add(-time.Minute).Unix()), ValidBefore: uint64(time.Now().Add(ttl).Unix())}
	return cert, cert.SignCert(rand.Reader, c.signer)
}
func (c *fakeCA) RevokeUser(_ context.Context, userID string) ([]uint64, error) {
	c.revoked = append(c.revoked, userID)
	return []uint64{1}, nil
}
func (c *fakeCA) Rotate(context.Context, string) error { return nil }

type fakeRecordings struct{}

func (fakeRecordings) Open(context.Context, string) (io.ReadCloser, error) {
	return io.NopCloser(strings.NewReader(`{"version":2}` + "\n")), nil
}
func (fakeRecordings) Events(context.Context, string) (io.ReadCloser, error) {
	return io.NopCloser(strings.NewReader("")), nil
}
func (fakeRecordings) Info(context.Context, string) (any, error) {
	return map[string]any{"id": "rec_1"}, nil
}
func (fakeRecordings) Verify(context.Context, string) (any, error) {
	return map[string]any{"ok": true}, nil
}
func (fakeRecordings) Search(context.Context, string, int) ([]SearchHit, error) {
	return []SearchHit{{RecordingID: "rec_1", SessionID: "s_1"}}, nil
}

type fakeTester struct{ fp string }

func (f fakeTester) TestTarget(context.Context, *core.Target) (*TargetTest, error) {
	return &TargetTest{Reachable: true, HostKeyType: "ssh-ed25519", Fingerprint: f.fp}, nil
}

type fakeNotifier struct {
	mu   sync.Mutex
	msgs []notify.Message
}

func (n *fakeNotifier) Notify(_ context.Context, m notify.Message) {
	n.mu.Lock()
	n.msgs = append(n.msgs, m)
	n.mu.Unlock()
}

func (n *fakeNotifier) events() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	var out []string
	for _, m := range n.msgs {
		out = append(out, m.Event)
	}
	return out
}

// ---------- harness ----------

type harness struct {
	t      *testing.T
	cfg    *config.Config
	st     *store.Store
	box    *secrets.Box
	aud    *fakeAudit
	clock  *clock
	auth   *auth.Service
	srv    *Server
	ca     *fakeCA
	reg    *sessions.Registry
	notes  *fakeNotifier
	totps  map[string]string // user name → TOTP secret
	passwd string
}

func newHarness(t *testing.T, mod ...func(*config.Config)) *harness {
	t.Helper()
	ctx := context.Background()
	cfg := &config.Config{PublicURL: origin, JumpSuffix: ".ferret", Listen: config.Listen{SSH: ":2222", TrustedProxies: []string{"192.0.2.10/32"}}, Banner: "recorded\n"}
	for _, m := range mod {
		m(cfg)
	}
	st, err := store.OpenState(ctx, filepath.Join(t.TempDir(), "ferret.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	box, _ := secrets.New(bytes.Repeat([]byte{7}, 32))
	h := &harness{t: t, cfg: cfg, st: st, box: box, aud: &fakeAudit{}, clock: &clock{t: time.Now().UTC()}, ca: newFakeCA(),
		reg: sessions.NewRegistry(), notes: &fakeNotifier{}, totps: map[string]string{}, passwd: "correct horse battery"}
	h.auth, err = auth.New(auth.Options{Config: cfg, Store: st, Box: box, Audit: h.aud, Notifier: h.notes, Now: h.clock.Now, HTTPClient: http.DefaultClient})
	if err != nil {
		t.Fatal(err)
	}
	h.srv, err = New(Options{Config: cfg, Store: st, Box: box, Auth: h.auth, Audit: h.aud, CA: h.ca, Recordings: fakeRecordings{},
		Tester: fakeTester{fp: "SHA256:abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG"}, Registry: h.reg, Notifier: h.notes, UI: webui.Handler(), Now: h.clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// user creates a local user with the harness password and the given roles.
func (h *harness) user(name string, roles ...string) *core.User {
	h.t.Helper()
	hash, err := auth.HashPassword(h.passwd)
	if err != nil {
		h.t.Fatal(err)
	}
	u := &core.User{Name: name, Email: name + "@example.com", PasswordHash: hash}
	if err := h.st.CreateUser(context.Background(), u); err != nil {
		h.t.Fatal(err)
	}
	for _, r := range append([]string{core.RoleUser}, roles...) {
		_ = h.st.BindRole(context.Background(), r, "user", u.ID)
	}
	return u
}

type client struct {
	h      *harness
	cookie string
	csrf   string
	bearer string
	ip     string
	origin string
	noCSRF bool
	jar    map[string]string // other cookies (e.g. the OIDC binding cookie)
}

func (h *harness) client() *client { return &client{h: h, ip: "203.0.113.9:40000", origin: origin} }

type resp struct {
	*httptest.ResponseRecorder
	t *testing.T
}

func (r resp) json(v any) {
	r.t.Helper()
	if err := json.Unmarshal(r.Body.Bytes(), v); err != nil {
		r.t.Fatalf("decode %s: %v", r.Body.String(), err)
	}
}

func (r resp) errCode() string {
	var e apiError
	_ = json.Unmarshal(r.Body.Bytes(), &e)
	return e.Error.Code
}

func (c *client) do(method, path string, body any) resp {
	c.h.t.Helper()
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			c.h.t.Fatal(err)
		}
		rd = bytes.NewReader(b)
	}
	req := httptest.NewRequest(method, "https://ferret.example.com"+path, rd)
	req.RemoteAddr = c.ip
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if method != http.MethodGet && c.origin != "" {
		req.Header.Set("Origin", c.origin)
	}
	if c.cookie != "" {
		req.AddCookie(&http.Cookie{Name: auth.CookieName, Value: c.cookie})
	}
	for k, v := range c.jar {
		req.AddCookie(&http.Cookie{Name: k, Value: v})
	}
	if c.csrf != "" && !c.noCSRF {
		req.Header.Set("X-CSRF-Token", c.csrf)
	}
	if c.bearer != "" {
		req.Header.Set("Authorization", "Bearer "+c.bearer)
	}
	rec := httptest.NewRecorder()
	c.h.srv.ServeHTTP(rec, req)
	for _, ck := range rec.Result().Cookies() {
		if ck.Name == auth.CookieName {
			if ck.MaxAge < 0 || ck.Value == "" {
				c.cookie = ""
			} else {
				c.cookie = ck.Value
			}
			continue
		}
		if c.jar == nil {
			c.jar = map[string]string{}
		}
		if ck.MaxAge < 0 {
			delete(c.jar, ck.Name)
		} else {
			c.jar[ck.Name] = ck.Value
		}
	}
	return resp{rec, c.h.t}
}

// adopt stores csrf from a Me response.
func (c *client) adopt(r resp) map[string]any {
	c.h.t.Helper()
	var m map[string]any
	r.json(&m)
	if s, ok := m["csrf_token"].(string); ok {
		c.csrf = s
	}
	return m
}

func (h *harness) code(name string) string {
	c, err := totp.GenerateCodeCustom(h.totps[name], h.clock.Now(), totp.ValidateOpts{Period: 30, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1})
	if err != nil {
		h.t.Fatal(err)
	}
	return c
}

// login logs a user in completely, enrolling TOTP for admins on first login.
func (h *harness) login(name string) *client {
	h.t.Helper()
	c := h.client()
	r := c.do("POST", "/api/v1/auth/login", map[string]string{"username": name, "password": h.passwd})
	if r.Code != 200 {
		h.t.Fatalf("login %s: %d %s", name, r.Code, r.Body)
	}
	var m map[string]any
	r.json(&m)
	if m["mfa_required"] == true {
		h.clock.Advance(31 * time.Second) // fresh TOTP step
		r = c.do("POST", "/api/v1/auth/mfa", map[string]any{"mfa_token": m["mfa_token"], "totp": h.code(name)})
		if r.Code != 200 {
			h.t.Fatalf("mfa %s: %d %s", name, r.Code, r.Body)
		}
		r.json(&m)
	}
	c.csrf, _ = m["csrf_token"].(string)
	if m["mfa_enrollment_required"] == true {
		r = c.do("POST", "/api/v1/me/mfa/totp/begin", nil)
		var e auth.TOTPEnrollment
		r.json(&e)
		h.totps[name] = e.Secret
		r = c.do("POST", "/api/v1/me/mfa/totp/finish", map[string]string{"enroll_id": e.EnrollID, "code": h.code(name)})
		if r.Code != 200 {
			h.t.Fatalf("enroll %s: %d %s", name, r.Code, r.Body)
		}
		c.adopt(r)
	}
	return c
}

// enrollTOTP adds a TOTP factor for a logged-in user and re-authenticates with password+TOTP.
func (h *harness) enrollTOTP(c *client, name string) {
	h.t.Helper()
	var e auth.TOTPEnrollment
	c.do("POST", "/api/v1/me/mfa/totp/begin", nil).json(&e)
	h.totps[name] = e.Secret
	if r := c.do("POST", "/api/v1/me/mfa/totp/finish", map[string]string{"enroll_id": e.EnrollID, "code": h.code(name)}); r.Code != 200 {
		h.t.Fatalf("enroll %s: %d %s", name, r.Code, r.Body)
	}
	h.clock.Advance(31 * time.Second)
	if r := c.do("POST", "/api/v1/auth/reauth", map[string]any{"password": h.passwd, "totp": h.code(name)}); r.Code != 200 {
		h.t.Fatalf("reauth %s: %d %s", name, r.Code, r.Body)
	}
}
