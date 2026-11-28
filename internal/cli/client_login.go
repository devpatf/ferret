package cli

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

func init() {
	register(func(root *cobra.Command) {
		root.PersistentFlags().StringVar(&serverFlag, "server", "", "Ferret server URL (default: from `ferret login` or FERRET_SERVER)")
		var noBrowser bool
		cmd := &cobra.Command{
			Use:   "login <url>",
			Short: "Log in via the browser and load a short-lived SSH certificate into ssh-agent",
			Args:  cobra.ExactArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				ctx, cancel := context.WithTimeout(cmd.Context(), 5*time.Minute)
				defer cancel()
				opener := openBrowser
				if noBrowser {
					opener = nil
				}
				return runLogin(ctx, args[0], cmd.OutOrStdout(), opener)
			},
		}
		cmd.Flags().BoolVar(&noBrowser, "no-browser", false, "only print the login URL")
		root.AddCommand(cmd)
	})
}

// exchangeResponse is the body of POST /api/v1/cli/exchange.
type exchangeResponse struct {
	Certificate    string          `json:"certificate"`
	ValidBefore    time.Time       `json:"valid_before"`
	Token          string          `json:"token"`
	TokenExpiresAt time.Time       `json:"token_expires_at"`
	SSHHost        string          `json:"ssh_host"`
	JumpSuffix     string          `json:"jump_suffix"`
	KnownHostsLine string          `json:"known_hosts_line"`
	User           json.RawMessage `json:"user"`
}

// pkce returns a verifier (43 chars base64url, 256 bits) and its S256 challenge.
func pkce() (verifier, challenge string) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	verifier = base64.RawURLEncoding.EncodeToString(b)
	return verifier, s256(verifier)
}

func s256(v string) string {
	h := sha256.Sum256([]byte(v))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

func randomState() string {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// loginURL builds the browser URL for the CLI login.
func loginURL(server string, port int, state, challenge string) string {
	q := url.Values{}
	q.Set("port", strconv.Itoa(port))
	q.Set("state", state)
	q.Set("code_challenge", challenge)
	q.Set("code_challenge_method", "S256")
	return strings.TrimRight(server, "/") + "/cli/login?" + q.Encode()
}

const callbackPage = `<!doctype html><html><head><meta charset="utf-8"><title>Ferret</title></head>` +
	`<body><p>Ferret login complete. You can close this window and return to the terminal.</p></body></html>`

// waitForCode serves /callback on ln until a request with the expected state arrives.
func waitForCode(ctx context.Context, ln net.Listener, state string) (string, error) {
	type result struct {
		code string
		err  error
	}
	ch := make(chan result, 1)
	mux := http.NewServeMux()
	mux.HandleFunc("/callback", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if e := q.Get("error"); e != "" {
			http.Error(w, "login failed", http.StatusBadRequest)
			select {
			case ch <- result{err: fmt.Errorf("login failed: %s", e)}:
			default:
			}
			return
		}
		got := q.Get("state")
		if subtle.ConstantTimeCompare([]byte(got), []byte(state)) != 1 {
			http.Error(w, "invalid state", http.StatusBadRequest)
			return // ignore forged callbacks, keep waiting
		}
		code := q.Get("code")
		if code == "" {
			http.Error(w, "missing code", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'none'")
		_, _ = io.WriteString(w, callbackPage)
		select {
		case ch <- result{code: code}:
		default:
		}
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	defer func() {
		sctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	select {
	case r := <-ch:
		return r.code, r.err
	case <-ctx.Done():
		return "", errors.New("timed out waiting for the browser login")
	}
}

// runLogin performs the complete browser login. opener may be nil (print URL only).
func runLogin(ctx context.Context, server string, out io.Writer, opener func(string) error) error {
	u, err := url.Parse(server)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return fmt.Errorf("invalid server URL %q", server)
	}
	server = strings.TrimRight(u.Scheme+"://"+u.Host+u.Path, "/")
	p, err := paths()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(p.Dir, 0o700); err != nil {
		return err
	}
	signer, priv, err := loadOrCreateKey(p.Key)
	if err != nil {
		return err
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	state := randomState()
	verifier, challenge := pkce()
	link := loginURL(server, port, state, challenge)
	fmt.Fprintf(out, "Open this URL to log in:\n  %s\n", link)
	if opener != nil {
		_ = opener(link)
	}
	code, err := waitForCode(ctx, ln, state)
	if err != nil {
		return err
	}

	c := &apiClient{Server: server, HTTP: &http.Client{Timeout: 60 * time.Second}}
	var resp exchangeResponse
	err = c.do(ctx, http.MethodPost, "/api/v1/cli/exchange", map[string]string{
		"code":          code,
		"code_verifier": verifier,
		"public_key":    strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))),
	}, &resp)
	if err != nil {
		return fmt.Errorf("exchange: %w", err)
	}
	if err := saveLogin(p, server, &resp); err != nil {
		return err
	}
	var name struct {
		Name string `json:"name"`
	}
	_ = json.Unmarshal(resp.User, &name)
	fmt.Fprintf(out, "Logged in as %s. Certificate valid until %s.\n", name.Name, resp.ValidBefore.Local().Format(time.RFC1123))
	if err := addToAgent(priv, resp.Certificate, resp.ValidBefore); err != nil {
		fmt.Fprintf(out, "warning: certificate not added to ssh-agent: %v\n", err)
	}
	return nil
}

func saveLogin(p clientPaths, server string, resp *exchangeResponse) error {
	if _, err := parseCert(resp.Certificate); err != nil {
		return fmt.Errorf("server returned an invalid certificate: %w", err)
	}
	if err := writeFileAtomic(p.Cert, []byte(strings.TrimSpace(resp.Certificate)+"\n"), 0o644); err != nil {
		return err
	}
	if resp.KnownHostsLine != "" {
		if err := writeFileAtomic(p.KnownHosts, []byte(strings.TrimSpace(resp.KnownHostsLine)+"\n"), 0o644); err != nil {
			return err
		}
	}
	return saveClientConfig(&clientConfig{
		Server: server, Token: resp.Token, TokenExpiresAt: resp.TokenExpiresAt,
		SSHHost: resp.SSHHost, JumpSuffix: resp.JumpSuffix, User: resp.User,
	})
}

// loadOrCreateKey reads the CLI's Ed25519 key or creates it (mode 0600).
func loadOrCreateKey(path string) (ssh.Signer, ed25519.PrivateKey, error) {
	if b, err := os.ReadFile(path); err == nil {
		k, err := ssh.ParseRawPrivateKey(b)
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %w", path, err)
		}
		var priv ed25519.PrivateKey
		switch v := k.(type) {
		case *ed25519.PrivateKey:
			priv = *v
		case ed25519.PrivateKey:
			priv = v
		default:
			return nil, nil, fmt.Errorf("%s: not an ed25519 key", path)
		}
		s, err := ssh.NewSignerFromKey(priv)
		return s, priv, err
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, nil, err
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	blk, err := ssh.MarshalPrivateKey(priv, "ferret")
	if err != nil {
		return nil, nil, err
	}
	if err := writeFileAtomic(path, pem.EncodeToMemory(blk), 0o600); err != nil {
		return nil, nil, err
	}
	s, err := ssh.NewSignerFromKey(priv)
	return s, priv, err
}

func parseCert(s string) (*ssh.Certificate, error) {
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(s))
	if err != nil {
		return nil, err
	}
	c, ok := pub.(*ssh.Certificate)
	if !ok {
		return nil, errors.New("not a certificate")
	}
	return c, nil
}

// addToAgent loads key+certificate into the running ssh-agent until validBefore.
func addToAgent(priv ed25519.PrivateKey, certText string, validBefore time.Time) error {
	sock := os.Getenv("SSH_AUTH_SOCK")
	if sock == "" {
		return errors.New("SSH_AUTH_SOCK is not set")
	}
	cert, err := parseCert(certText)
	if err != nil {
		return err
	}
	conn, err := net.Dial("unix", sock)
	if err != nil {
		return err
	}
	defer conn.Close()
	life := time.Until(validBefore)
	if life <= 0 {
		return errors.New("certificate already expired")
	}
	return agent.NewClient(conn).Add(agent.AddedKey{
		PrivateKey:   priv,
		Certificate:  cert,
		Comment:      "ferret:" + cert.KeyId,
		LifetimeSecs: uint32(life / time.Second),
	})
}

func openBrowser(u string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", u)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", u)
	default:
		cmd = exec.Command("xdg-open", u)
	}
	cmd.Stdout, cmd.Stderr = nil, nil
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { _ = cmd.Wait() }()
	return nil
}
