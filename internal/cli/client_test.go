package cli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/devpatf/ferret/internal/core"
)

func setupClientDirs(t *testing.T) clientPaths {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("FERRET_CONFIG_DIR", filepath.Join(dir, "ferret"))
	t.Setenv("HOME", dir)
	t.Setenv("FERRET_TOKEN", "")
	t.Setenv("FERRET_SERVER", "")
	t.Setenv("SSH_AUTH_SOCK", "")
	serverFlag = ""
	p, err := paths()
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// testCA signs user certificates for the fake server.
func testCA(t *testing.T) ssh.Signer {
	t.Helper()
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func signCert(t *testing.T, ca ssh.Signer, pubText string, validBefore time.Time) string {
	t.Helper()
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(pubText))
	if err != nil {
		t.Fatal(err)
	}
	c := &ssh.Certificate{Key: pub, Serial: 7, CertType: ssh.UserCert, KeyId: "u_alice:7", ValidPrincipals: []string{"alice"},
		ValidAfter: uint64(time.Now().Add(-time.Minute).Unix()), ValidBefore: uint64(validBefore.Unix())}
	if err := c.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(c)))
}

func TestLoginPKCEFlow(t *testing.T) {
	p := setupClientDirs(t)
	ca := testCA(t)
	var mu sync.Mutex
	codes := map[string]string{} // code -> challenge
	var gotPub string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/cli/exchange":
			var req struct{ Code, CodeVerifier, PublicKey string }
			var raw map[string]string
			_ = json.NewDecoder(r.Body).Decode(&raw)
			req.Code, req.CodeVerifier, req.PublicKey = raw["code"], raw["code_verifier"], raw["public_key"]
			mu.Lock()
			ch, ok := codes[req.Code]
			delete(codes, req.Code)
			mu.Unlock()
			if !ok || s256(req.CodeVerifier) != ch {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":{"code":"bad_request","message":"invalid code or verifier"}}`))
				return
			}
			mu.Lock()
			gotPub = req.PublicKey
			mu.Unlock()
			vb := time.Now().Add(8 * time.Hour).UTC().Truncate(time.Second)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"certificate": signCert(t, ca, req.PublicKey, vb), "valid_before": vb,
				"token": "fer_testtoken", "token_expires_at": time.Now().Add(8 * time.Hour),
				"ssh_host": "ferret.example.com:2222", "jump_suffix": ".ferret",
				"known_hosts_line": "@cert-authority *.ferret " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(ca.PublicKey()))),
				"user":             map[string]any{"id": "u_alice", "name": "alice"},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	// The "browser": parse the login URL, register the code with the server and hit the callback.
	browser := func(link string) error {
		u, err := url.Parse(link)
		if err != nil {
			return err
		}
		q := u.Query()
		if u.Path != "/cli/login" || q.Get("code_challenge_method") != "S256" || len(q.Get("code_challenge")) != 43 {
			t.Errorf("unexpected login URL %s", link)
		}
		go func() {
			cb := "http://127.0.0.1:" + q.Get("port") + "/callback"
			// a forged callback with the wrong state must be rejected and must not end the flow
			resp, err := http.Get(cb + "?code=evil&state=wrong")
			if err == nil {
				if resp.StatusCode != http.StatusBadRequest {
					t.Errorf("forged state accepted: %d", resp.StatusCode)
				}
				resp.Body.Close()
			}
			mu.Lock()
			codes["c0de"] = q.Get("code_challenge")
			mu.Unlock()
			resp, err = http.Get(cb + "?code=c0de&state=" + url.QueryEscape(q.Get("state")))
			if err != nil {
				t.Error(err)
				return
			}
			resp.Body.Close()
		}()
		return nil
	}
	var out bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := runLogin(ctx, srv.URL, &out, browser); err != nil {
		t.Fatalf("login: %v\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), "Logged in as alice") {
		t.Fatalf("output: %s", out.String())
	}
	cfg, err := loadClientConfig()
	if err != nil || cfg.Token != "fer_testtoken" || cfg.SSHHost != "ferret.example.com:2222" || cfg.Server != srv.URL {
		t.Fatalf("config: %+v %v", cfg, err)
	}
	for _, f := range []string{p.Config, p.Key} {
		fi, err := os.Stat(f)
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s: mode %v err %v", f, fi.Mode(), err)
		}
	}
	signer, _, err := loadOrCreateKey(p.Key)
	if err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if want := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))); gotPub != want {
		t.Fatalf("exchanged public key %q, want stored key %q", gotPub, want)
	}
	if certExpiresSoon(p.Cert, time.Now(), 5*time.Minute) {
		t.Fatal("fresh certificate considered expiring")
	}
	if !certExpiresSoon(p.Cert, time.Now().Add(8*time.Hour), 5*time.Minute) {
		t.Fatal("certificate should expire")
	}
}

func TestPKCE(t *testing.T) {
	v, c := pkce()
	if len(v) < 43 || c != s256(v) || c == v {
		t.Fatalf("bad pkce %q %q", v, c)
	}
	// RFC 7636 appendix B test vector
	if got := s256("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"); got != "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM" {
		t.Fatalf("s256 = %s", got)
	}
}

func TestSSHArgv(t *testing.T) {
	p := clientPaths{Dir: "/home/alice/.config/ferret", Key: "/k", Cert: "/k-cert.pub", KnownHosts: "/kh"}
	cfg := &clientConfig{SSHHost: "ferret.example.com:2222", JumpSuffix: ".ferret"}
	argv, err := sshArgv(p, cfg, "root@db01", []string{"-v"})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"ssh", "-o", "ProxyJump=ferret.example.com:2222", "-o", "UserKnownHostsFile=/kh", "-o", "CertificateFile=/k-cert.pub",
		"-i", "/k", "-o", "IdentitiesOnly=yes", "-v", "root@db01.ferret"}
	if strings.Join(argv, " ") != strings.Join(want, " ") {
		t.Fatalf("argv = %q", argv)
	}
	if argv, _ := sshArgv(p, cfg, "root@db01.ferret", nil); argv[len(argv)-1] != "root@db01.ferret" {
		t.Fatalf("suffix doubled: %q", argv)
	}
	for _, bad := range []string{"db01", "@db01", "root@", "-oProxyCommand=x@db01", "root@db01@x"} {
		if _, err := sshArgv(p, cfg, bad, nil); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestReplaceBlock(t *testing.T) {
	block := "# BEGIN ferret x\nHost *.ferret\n    ProxyJump ferret.example.com\n# END ferret\n"
	if got := replaceBlock("", block); got != block {
		t.Fatalf("empty: %q", got)
	}
	existing := "Host cobalt\n    User alice\n"
	got := replaceBlock(existing, block)
	if !strings.HasPrefix(got, block) || !strings.HasSuffix(got, existing) {
		t.Fatalf("prepend: %q", got)
	}
	newBlock := strings.Replace(block, "ferret.example.com", "ferret.example.com:2222", 1)
	again := replaceBlock(got, newBlock)
	if strings.Count(again, "# BEGIN ferret") != 1 || !strings.Contains(again, ":2222") || !strings.HasSuffix(again, existing) {
		t.Fatalf("replace: %q", again)
	}
}

func TestConfigWrite(t *testing.T) {
	p := setupClientDirs(t)
	home := os.Getenv("HOME")
	if err := saveClientConfig(&clientConfig{Server: "https://ferret.example.com", SSHHost: "ferret.example.com:2222", JumpSuffix: ".ferret"}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.KnownHosts, []byte("@cert-authority *.ferret ssh-ed25519 AAAA test\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(home, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".ssh", "config"), []byte("Host cobalt\n    User alice\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		root := NewRoot()
		root.SetArgs([]string{"config", "--write"})
		root.SetOut(&bytes.Buffer{})
		if err := root.Execute(); err != nil {
			t.Fatal(err)
		}
	}
	b, _ := os.ReadFile(filepath.Join(home, ".ssh", "config"))
	s := string(b)
	if strings.Count(s, "# BEGIN ferret") != 1 || !strings.Contains(s, "ProxyJump ferret.example.com:2222") || !strings.Contains(s, "Host cobalt") {
		t.Fatalf("ssh config:\n%s", s)
	}
	kh, _ := os.ReadFile(filepath.Join(home, ".ssh", "known_hosts.ferret"))
	if !strings.Contains(string(kh), "@cert-authority *.ferret") {
		t.Fatalf("known_hosts: %q", kh)
	}
}

func TestParseAt(t *testing.T) {
	loc := time.UTC
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, loc) // Saturday
	cases := []struct {
		in   string
		want time.Time
	}{
		{"Mon 09:00", time.Date(2026, 11, 30, 9, 0, 0, 0, loc)},
		{"sat 13:00", time.Date(2026, 11, 28, 13, 0, 0, 0, loc)},
		{"Sat 11:00", time.Date(2026, 12, 5, 11, 0, 0, 0, loc)},
		{"18:30", time.Date(2026, 11, 28, 18, 30, 0, 0, loc)},
		{"08:00", time.Date(2026, 11, 29, 8, 0, 0, 0, loc)},
		{"2026-12-01T10:00:00Z", time.Date(2026, 12, 1, 10, 0, 0, 0, loc)},
	}
	for _, c := range cases {
		got, err := parseAt(c.in, now)
		if err != nil || !got.Equal(c.want) {
			t.Errorf("parseAt(%q) = %v, %v; want %v", c.in, got, err, c.want)
		}
	}
	for _, bad := range []string{"Funday 09:00", "Mon 25:00", "a b c"} {
		if _, err := parseAt(bad, now); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestPolicyTestCommand(t *testing.T) {
	setupClientDirs(t)
	var body map[string]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/policies/simulate" || r.Header.Get("Authorization") != "Bearer fer_x" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		_ = json.NewEncoder(w).Encode(core.Decision{Allowed: false, Policy: "db-team-prod", Reasons: []string{`rule "db-team-prod": outside allowed time window`},
			Trace: []core.TraceStep{{Policy: "db-team-prod", Effect: "allow", Matched: true, Failed: []string{"outside allowed time window"}}}})
	}))
	defer srv.Close()
	t.Setenv("FERRET_TOKEN", "fer_x")
	root := NewRoot()
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetArgs([]string{"--server", srv.URL, "policy", "test", "alice", "root@db01", "--action", "exec", "--from", "203.0.113.9", "--at", "2026-11-30T09:00:00Z"})
	if err := root.Execute(); err != nil {
		t.Fatal(err)
	}
	if body["user"] != "alice" || body["login"] != "root" || body["target"] != "db01" || body["action"] != "exec" || body["source_ip"] != "203.0.113.9" || body["at"] != "2026-11-30T09:00:00Z" {
		t.Fatalf("body %v", body)
	}
	if !strings.Contains(out.String(), "DENIED by db-team-prod") || !strings.Contains(out.String(), "outside allowed time window") {
		t.Fatalf("out: %s", out.String())
	}
}

func TestAPIErrorAndPagination(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("cursor") {
		case "":
			_, _ = w.Write([]byte(`{"items":[{"id":"a"},{"id":"b"}],"next_cursor":"c2"}`))
		case "c2":
			_, _ = w.Write([]byte(`{"items":[{"id":"c"}],"next_cursor":""}`))
		default:
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":{"code":"forbidden","message":"nope"}}`))
		}
	}))
	defer srv.Close()
	c := &apiClient{Server: srv.URL, HTTP: srv.Client()}
	items, err := list[struct{ ID string }](context.Background(), c, "/api/v1/x")
	if err != nil || len(items) != 3 || items[2].ID != "c" {
		t.Fatalf("%v %v", items, err)
	}
	err = c.do(context.Background(), http.MethodGet, "/api/v1/x?cursor=bad", nil, nil)
	ae, ok := err.(*APIError)
	if !ok || ae.Code != "forbidden" || ae.Status != 403 {
		t.Fatalf("err %v", err)
	}
}
