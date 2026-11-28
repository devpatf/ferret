// Package connectortest provides an in-process fake target sshd for tests: it trusts a user CA
// (like TrustedUserCAKeys), runs a tiny line-echo shell, a few exec commands, an SFTP server
// (github.com/pkg/sftp) and supports local/remote port forwarding.
package connectortest

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"github.com/devpatf/ferret/internal/core"
)

// Options configure a fake target.
type Options struct {
	TrustedCA     ssh.PublicKey // accepts user certificates signed by this key
	AuthorizedKey ssh.PublicKey // accepts this plain key
	Password      string        // accepts this password
	HostCA        ssh.Signer    // if set, also presents a host certificate for "127.0.0.1"
	SFTPRoot      string        // working directory of the SFTP server
}

// Target is a running fake sshd.
type Target struct {
	Addr    string
	Port    int
	HostKey ssh.Signer

	o  Options
	ln net.Listener

	mu       sync.Mutex
	requests []string
	certs    []*ssh.Certificate
	users    []string
	wg       sync.WaitGroup
}

// Start runs a fake target until the test ends.
func Start(t testing.TB, o Options) *Target {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hk, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tg := &Target{Addr: ln.Addr().String(), Port: ln.Addr().(*net.TCPAddr).Port, HostKey: hk, o: o, ln: ln}
	cfg := tg.serverConfig(t)
	tg.wg.Add(1)
	go func() {
		defer tg.wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			tg.wg.Add(1)
			go func() {
				defer tg.wg.Done()
				tg.serve(c, cfg)
			}()
		}
	}()
	t.Cleanup(func() {
		ln.Close()
	})
	return tg
}

func (tg *Target) serverConfig(t testing.TB) *ssh.ServerConfig {
	checker := &ssh.CertChecker{
		IsUserAuthority: func(k ssh.PublicKey) bool {
			return tg.o.TrustedCA != nil && string(k.Marshal()) == string(tg.o.TrustedCA.Marshal())
		},
		SupportedCriticalOptions: []string{"source-address"},
	}
	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if cert, ok := key.(*ssh.Certificate); ok {
				p, err := checker.Authenticate(conn, cert)
				if err == nil {
					tg.mu.Lock()
					tg.certs = append(tg.certs, cert)
					tg.mu.Unlock()
				}
				return p, err
			}
			if tg.o.AuthorizedKey != nil && string(key.Marshal()) == string(tg.o.AuthorizedKey.Marshal()) {
				return &ssh.Permissions{}, nil
			}
			return nil, fmt.Errorf("unknown key")
		},
	}
	if tg.o.Password != "" {
		cfg.PasswordCallback = func(conn ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) {
			if string(pw) == tg.o.Password {
				return &ssh.Permissions{}, nil
			}
			return nil, fmt.Errorf("wrong password")
		}
	}
	cfg.AddHostKey(tg.HostKey)
	if tg.o.HostCA != nil {
		cert := &ssh.Certificate{
			Key: tg.HostKey.PublicKey(), CertType: ssh.HostCert, KeyId: "target", ValidPrincipals: []string{"127.0.0.1"},
			ValidAfter: uint64(time.Now().Add(-time.Minute).Unix()), ValidBefore: uint64(time.Now().Add(time.Hour).Unix()),
		}
		if err := cert.SignCert(rand.Reader, tg.o.HostCA); err != nil {
			t.Fatal(err)
		}
		cs, err := ssh.NewCertSigner(cert, tg.HostKey)
		if err != nil {
			t.Fatal(err)
		}
		cfg.AddHostKey(cs)
	}
	return cfg
}

// Fingerprint is the SHA256 fingerprint of the host key.
func (tg *Target) Fingerprint() string { return ssh.FingerprintSHA256(tg.HostKey.PublicKey()) }

// CoreTarget returns a target definition pinned to this fake target.
func (tg *Target) CoreTarget(name string) *core.Target {
	return &core.Target{
		Name: name, Address: "127.0.0.1", Port: tg.Port, Auth: core.TargetAuthCA, Enabled: true,
		HostKeyPins: []string{tg.Fingerprint()}, Tags: map[string]string{"env": "test"},
	}
}

// Requests returns the channel request types seen so far.
func (tg *Target) Requests() []string {
	tg.mu.Lock()
	defer tg.mu.Unlock()
	return append([]string(nil), tg.requests...)
}

// Certs returns the user certificates presented by clients.
func (tg *Target) Certs() []*ssh.Certificate {
	tg.mu.Lock()
	defer tg.mu.Unlock()
	return append([]*ssh.Certificate(nil), tg.certs...)
}

func (tg *Target) record(r string) {
	tg.mu.Lock()
	tg.requests = append(tg.requests, r)
	tg.mu.Unlock()
}

func (tg *Target) serve(c net.Conn, cfg *ssh.ServerConfig) {
	defer c.Close()
	sc, chans, reqs, err := ssh.NewServerConn(c, cfg)
	if err != nil {
		return
	}
	defer sc.Close()
	tg.mu.Lock()
	tg.users = append(tg.users, sc.User())
	tg.mu.Unlock()
	fw := &forwards{conn: sc, ls: map[string]net.Listener{}}
	defer fw.closeAll()
	go func() {
		for r := range reqs {
			tg.record("global:" + r.Type)
			switch r.Type {
			case "tcpip-forward":
				fw.listen(r)
			case "cancel-tcpip-forward":
				fw.cancel(r)
			default:
				if r.WantReply {
					r.Reply(false, nil)
				}
			}
		}
	}()
	for nc := range chans {
		switch nc.ChannelType() {
		case "session":
			ch, creqs, err := nc.Accept()
			if err != nil {
				continue
			}
			go tg.session(sc.User(), ch, creqs)
		case "direct-tcpip":
			var m struct {
				Host       string
				Port       uint32
				OriginHost string
				OriginPort uint32
			}
			if ssh.Unmarshal(nc.ExtraData(), &m) != nil || m.Host != "127.0.0.1" {
				nc.Reject(ssh.Prohibited, "only 127.0.0.1")
				continue
			}
			tc, err := net.Dial("tcp", net.JoinHostPort(m.Host, strconv.Itoa(int(m.Port))))
			if err != nil {
				nc.Reject(ssh.ConnectionFailed, err.Error())
				continue
			}
			ch, creqs, err := nc.Accept()
			if err != nil {
				tc.Close()
				continue
			}
			go ssh.DiscardRequests(creqs)
			go pipe(ch, tc)
		default:
			nc.Reject(ssh.UnknownChannelType, "unsupported")
		}
	}
}

func pipe(ch ssh.Channel, c net.Conn) {
	done := make(chan struct{}, 2)
	go func() { io.Copy(ch, c); ch.CloseWrite(); done <- struct{}{} }()
	go func() {
		io.Copy(c, ch)
		if tc, ok := c.(*net.TCPConn); ok {
			tc.CloseWrite()
		}
		done <- struct{}{}
	}()
	<-done
	<-done
	ch.Close()
	c.Close()
}

func exit(ch ssh.Channel, code uint32) {
	ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{code}))
	ch.Close()
}

func (tg *Target) session(user string, ch ssh.Channel, reqs <-chan *ssh.Request) {
	started := false
	for r := range reqs {
		tg.record(r.Type)
		ok := true
		// like sshd: reply before the program starts (it may exit and close the channel at once)
		var start func()
		switch r.Type {
		case "pty-req", "env", "auth-agent-req@openssh.com", "x11-req":
		case "window-change", "signal":
			continue
		case "shell":
			if started {
				ok = false
				break
			}
			started = true
			start = func() { tg.shell(user, ch) }
		case "exec":
			var e struct{ Command string }
			ssh.Unmarshal(r.Payload, &e)
			tg.record("exec:" + e.Command)
			started = true
			start = func() { tg.exec(e.Command, ch) }
		case "subsystem":
			var s struct{ Name string }
			ssh.Unmarshal(r.Payload, &s)
			if s.Name != "sftp" {
				ok = false
				break
			}
			started = true
			start = func() {
				opts := []sftp.ServerOption{}
				if tg.o.SFTPRoot != "" {
					opts = append(opts, sftp.WithServerWorkingDirectory(tg.o.SFTPRoot))
				}
				srv, err := sftp.NewServer(ch, opts...)
				if err != nil {
					exit(ch, 1)
					return
				}
				srv.Serve()
				exit(ch, 0)
			}
		default:
			ok = false
		}
		if r.WantReply {
			r.Reply(ok, nil)
		}
		if ok && start != nil {
			go start()
		}
	}
}

func (tg *Target) shell(user string, ch ssh.Channel) {
	fmt.Fprintf(ch, "welcome %s\r\n$ ", user)
	rd := bufio.NewReader(ch)
	var line []byte
	for {
		b, err := rd.ReadByte()
		if err != nil {
			exit(ch, 0)
			return
		}
		if b != '\r' && b != '\n' {
			line = append(line, b)
			continue
		}
		l := string(line)
		line = line[:0]
		if l == "exit" {
			exit(ch, 0)
			return
		}
		fmt.Fprintf(ch, "\r\necho: %s\r\n$ ", l)
	}
}

func (tg *Target) exec(cmd string, ch ssh.Channel) {
	f := strings.Fields(cmd)
	if len(f) == 0 {
		exit(ch, 127)
		return
	}
	switch f[0] {
	case "echo":
		fmt.Fprintf(ch, "%s\n", strings.Join(f[1:], " "))
		exit(ch, 0)
	case "fail":
		fmt.Fprintf(ch.Stderr(), "boom\n")
		exit(ch, 3)
	case "cat":
		io.Copy(ch, ch)
		exit(ch, 0)
	case "big":
		n, _ := strconv.Atoi(f[1])
		ch.Write([]byte(strings.Repeat("x", n)))
		exit(ch, 0)
	case "sleep":
		io.Copy(io.Discard, ch)
		exit(ch, 0)
	case "scp":
		// minimal sink for "scp -t": ack everything, skip file contents
		rd := bufio.NewReader(ch)
		ch.Write([]byte{0})
		for {
			l, err := rd.ReadString('\n')
			if err != nil {
				exit(ch, 0)
				return
			}
			ch.Write([]byte{0})
			if strings.HasPrefix(l, "C") {
				parts := strings.SplitN(strings.TrimSpace(l[1:]), " ", 3)
				n, _ := strconv.Atoi(parts[1])
				io.CopyN(io.Discard, rd, int64(n)+1)
				ch.Write([]byte{0})
			}
		}
	default:
		fmt.Fprintf(ch.Stderr(), "unknown command\n")
		exit(ch, 127)
	}
}

// ---------- remote forwarding ----------

type forwards struct {
	conn *ssh.ServerConn
	mu   sync.Mutex
	ls   map[string]net.Listener
}

func (f *forwards) listen(r *ssh.Request) {
	var m struct {
		Addr string
		Port uint32
	}
	if ssh.Unmarshal(r.Payload, &m) != nil {
		r.Reply(false, nil)
		return
	}
	ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(m.Port))))
	if err != nil {
		r.Reply(false, nil)
		return
	}
	port := uint32(ln.Addr().(*net.TCPAddr).Port)
	key := net.JoinHostPort(m.Addr, strconv.Itoa(int(port)))
	f.mu.Lock()
	f.ls[key] = ln
	f.mu.Unlock()
	r.Reply(true, ssh.Marshal(struct{ Port uint32 }{port}))
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			ra := c.RemoteAddr().(*net.TCPAddr)
			payload := ssh.Marshal(struct {
				Addr       string
				Port       uint32
				OriginAddr string
				OriginPort uint32
			}{m.Addr, port, ra.IP.String(), uint32(ra.Port)})
			ch, reqs, err := f.conn.OpenChannel("forwarded-tcpip", payload)
			if err != nil {
				c.Close()
				continue
			}
			go ssh.DiscardRequests(reqs)
			go pipe(ch, c)
		}
	}()
}

func (f *forwards) cancel(r *ssh.Request) {
	var m struct {
		Addr string
		Port uint32
	}
	ssh.Unmarshal(r.Payload, &m)
	key := net.JoinHostPort(m.Addr, strconv.Itoa(int(m.Port)))
	f.mu.Lock()
	ln := f.ls[key]
	delete(f.ls, key)
	f.mu.Unlock()
	if ln != nil {
		ln.Close()
	}
	r.Reply(ln != nil, nil)
}

func (f *forwards) closeAll() {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, ln := range f.ls {
		ln.Close()
	}
}

// StartEcho runs a TCP echo server until the test ends and returns its address.
func StartEcho(t testing.TB) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				io.Copy(c, c)
			}()
		}
	}()
	return ln.Addr().String()
}
