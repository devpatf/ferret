package api

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/devpatf/ferret/internal/audit"
	"github.com/devpatf/ferret/internal/auth"
	"github.com/devpatf/ferret/internal/core"
)

type liveFake struct {
	info core.Session
	out  chan []byte
}

func (l *liveFake) Info() core.Session                 { return l.info }
func (l *liveFake) Terminate(string) error             { return nil }
func (l *liveFake) Subscribe() (<-chan []byte, func()) { return l.out, func() {} }

type termFake struct {
	mu      sync.Mutex
	in      []byte
	r       *io.PipeReader
	w       *io.PipeWriter
	resized [2]int
}

func newTerm() *termFake {
	r, w := io.Pipe()
	return &termFake{r: r, w: w}
}
func (t *termFake) Read(p []byte) (int, error) { return t.r.Read(p) }
func (t *termFake) Write(p []byte) (int, error) {
	t.mu.Lock()
	t.in = append(t.in, p...)
	t.mu.Unlock()
	return len(p), nil
}
func (t *termFake) Close() error { return t.w.Close() }
func (t *termFake) Resize(c, r int) error {
	t.mu.Lock()
	t.resized = [2]int{c, r}
	t.mu.Unlock()
	return nil
}
func (t *termFake) SessionID() string { return "s_web" }

type terms struct{ t *termFake }

func (x terms) OpenTerminal(_ context.Context, id *core.Identity, target, login string, cols, rows int) (core.Terminal, error) {
	return x.t, nil
}

func dial(t *testing.T, ts *httptest.Server, path, cookie, origin string) (*websocket.Conn, *http.Response, error) {
	h := http.Header{}
	h.Set("Origin", origin)
	h.Set("Cookie", auth.CookieName+"="+cookie)
	return websocket.Dial(context.Background(), "ws"+strings.TrimPrefix(ts.URL, "http")+path, &websocket.DialOptions{HTTPHeader: h})
}

func TestWebSockets(t *testing.T) {
	h := newHarness(t)
	h.user("carol", core.RoleAuditor)
	h.user("bob")
	carol, bob := h.login("carol"), h.login("bob")
	term := newTerm()
	h.srv.o.Terminals = terms{term}
	ts := httptest.NewServer(h.srv)
	defer ts.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	live := &liveFake{info: core.Session{ID: "s_live", UserID: "u_x", UserName: "bob", TargetName: "db01", Login: "root"}, out: make(chan []byte, 4)}
	h.reg.Register(live)
	if _, resp, err := dial(t, ts, "/api/v1/sessions/s_live/live", carol.cookie, "https://evil.example.net"); err == nil || resp.StatusCode != 403 {
		t.Fatalf("foreign origin accepted: %v", err)
	}
	if _, resp, err := dial(t, ts, "/api/v1/sessions/s_live/live", bob.cookie, origin); err == nil || resp.StatusCode != 403 {
		t.Fatalf("plain user may watch: %v", err)
	}
	c, _, err := dial(t, ts, "/api/v1/sessions/s_live/live", carol.cookie, origin)
	if err != nil {
		t.Fatal(err)
	}
	live.out <- []byte("hello")
	typ, data, err := c.Read(ctx)
	if err != nil || typ != websocket.MessageBinary || string(data) != "hello" {
		t.Fatalf("live: %v %v %q", err, typ, data)
	}
	c.Close(websocket.StatusNormalClosure, "")
	if h.aud.count(audit.TSessionWatched) != 1 {
		t.Fatal("session.watched missing")
	}

	// web terminal
	tc, _, err := dial(t, ts, "/api/v1/terminal?target=db01&login=root&cols=100&rows=30", bob.cookie, origin)
	if err != nil {
		t.Fatal(err)
	}
	_, data, err = tc.Read(ctx)
	var hello map[string]string
	_ = json.Unmarshal(data, &hello)
	if err != nil || hello["type"] != "session" || hello["id"] != "s_web" {
		t.Fatalf("hello: %v %s", err, data)
	}
	_ = tc.Write(ctx, websocket.MessageBinary, []byte("ls\n"))
	_ = tc.Write(ctx, websocket.MessageText, []byte(`{"type":"resize","cols":120,"rows":40}`))
	go func() { _, _ = term.w.Write([]byte("file1\n")) }()
	if _, data, err = tc.Read(ctx); err != nil || string(data) != "file1\n" {
		t.Fatalf("output: %v %q", err, data)
	}
	_ = term.w.Close()
	if _, data, err = tc.Read(ctx); err != nil || !strings.Contains(string(data), `"exit"`) {
		t.Fatalf("exit message: %v %q", err, data)
	}
	term.mu.Lock()
	defer term.mu.Unlock()
	if string(term.in) != "ls\n" || term.resized != [2]int{120, 40} {
		t.Fatalf("input %q resize %v", term.in, term.resized)
	}
}
