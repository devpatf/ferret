// Package intercept implements the transparent ProxyJump takeover (spec §3.2): a direct-tcpip
// channel to "<target><jump_suffix>:22" on the outer connection is answered by an inner SSH server
// that identifies itself with a host certificate for "<target><jump_suffix>" from Ferret's host
// CA. The inner login is bound to the already authenticated outer identity ("none" auth).
package intercept

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/devpatf/ferret/internal/connector"
	"github.com/devpatf/ferret/internal/proxy"
)

// HostCA issues host certificates (*ca.Authority).
type HostCA interface {
	IssueHostCert(pub ssh.PublicKey, principals []string, ttl time.Duration) (*ssh.Certificate, error)
	HostCAPublicKey() ssh.PublicKey
}

// Handler authorizes and serves inner connections (implemented by sshd, which owns the outer
// identity).
type Handler interface {
	// InnerAuth is the inner NoClientAuthCallback. conn.User() is the requested login. It returns
	// permissions to accept, a *ssh.PartialSuccessError for a step-up, or an error (use
	// *ssh.BannerError to show a message). extend moves the handshake deadline (browser step-up).
	InnerAuth(conn ssh.ConnMetadata, target string, extend func(time.Time)) (*ssh.Permissions, error)
	// ServeInner runs the session on the authenticated inner connection and returns when it ends.
	ServeInner(ctx context.Context, conn *ssh.ServerConn, chans <-chan ssh.NewChannel, reqs <-chan *ssh.Request, target string)
}

// Options configure an Interceptor.
type Options struct {
	HostKey          ssh.Signer // Ferret's own host key
	CA               HostCA
	Suffix           string // e.g. ".ferret"
	Version          string // server version string
	HandshakeTimeout time.Duration
	CertTTL          time.Duration
	Logger           *slog.Logger
	Now              func() time.Time
}

// Interceptor runs inner SSH servers on intercepted channels.
type Interceptor struct {
	o     Options
	mu    sync.Mutex
	cache map[string]cachedCert
}

type cachedCert struct {
	signer ssh.Signer
	ca     string
	until  time.Time
}

func New(o Options) *Interceptor {
	if o.Suffix == "" {
		o.Suffix = ".ferret"
	}
	if !strings.HasPrefix(o.Suffix, ".") {
		o.Suffix = "." + o.Suffix
	}
	if o.HandshakeTimeout <= 0 {
		o.HandshakeTimeout = 30 * time.Second
	}
	if o.CertTTL <= 0 {
		o.CertTTL = 24 * time.Hour
	}
	if o.Version == "" {
		o.Version = "SSH-2.0-Ferret"
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	return &Interceptor{o: o, cache: map[string]cachedCert{}}
}

// Match reports whether a direct-tcpip destination is an intercepted target and returns its
// name. Only port 22 is intercepted; anything else is ordinary port forwarding.
func (i *Interceptor) Match(host string, port uint32) (string, bool) {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	if port != 22 || !strings.HasSuffix(h, i.o.Suffix) {
		return "", false
	}
	name := strings.TrimSuffix(h, i.o.Suffix)
	if name == "" || len(name) > 253 || strings.ContainsAny(name, "@:/ ") {
		return "", false
	}
	return name, true
}

// MatchChannel parses a direct-tcpip channel open and reports an intercepted target.
func (i *Interceptor) MatchChannel(nc ssh.NewChannel) (string, bool) {
	if nc.ChannelType() != "direct-tcpip" {
		return "", false
	}
	var m proxy.DirectTCPIP
	if err := ssh.Unmarshal(nc.ExtraData(), &m); err != nil {
		return "", false
	}
	return i.Match(m.Host, m.Port)
}

// hostSigner returns a cached certificate signer for "<name><suffix>".
func (i *Interceptor) hostSigner(name string) (ssh.Signer, error) {
	host := name + i.o.Suffix
	caFP := ssh.FingerprintSHA256(i.o.CA.HostCAPublicKey())
	now := i.o.Now()
	i.mu.Lock()
	c, ok := i.cache[host]
	i.mu.Unlock()
	if ok && c.ca == caFP && now.Before(c.until) {
		return c.signer, nil
	}
	cert, err := i.o.CA.IssueHostCert(i.o.HostKey.PublicKey(), []string{host}, i.o.CertTTL)
	if err != nil {
		return nil, err
	}
	signer, err := ssh.NewCertSigner(cert, i.o.HostKey)
	if err != nil {
		return nil, err
	}
	i.mu.Lock()
	if len(i.cache) > 10000 {
		i.cache = map[string]cachedCert{}
	}
	i.cache[host] = cachedCert{signer: signer, ca: caFP, until: now.Add(i.o.CertTTL / 2)}
	i.mu.Unlock()
	return signer, nil
}

// Serve accepts the intercepted channel and runs the inner SSH server on it. remote is the outer
// client's address. It blocks until the inner connection ends.
func (i *Interceptor) Serve(ctx context.Context, nc ssh.NewChannel, name string, remote net.Addr, h Handler) {
	signer, err := i.hostSigner(name)
	if err != nil {
		i.o.Logger.Error("intercept: host certificate", "target", name, "err", err)
		_ = nc.Reject(ssh.ConnectionFailed, "internal error")
		return
	}
	ch, reqs, err := nc.Accept()
	if err != nil {
		return
	}
	go ssh.DiscardRequests(reqs)
	conn := &proxy.ChannelConn{
		Channel: ch,
		Local:   &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 22},
		Remote:  remote,
	}
	var tmu sync.Mutex
	timer := time.AfterFunc(i.o.HandshakeTimeout, func() { _ = ch.Close() })
	extend := func(t time.Time) {
		tmu.Lock()
		timer.Reset(time.Until(t))
		tmu.Unlock()
	}
	cfg := &ssh.ServerConfig{
		NoClientAuth: true,
		NoClientAuthCallback: func(cm ssh.ConnMetadata) (*ssh.Permissions, error) {
			return h.InnerAuth(cm, name, extend)
		},
		MaxAuthTries:  6,
		ServerVersion: i.o.Version,
	}
	connector.ApplyAlgorithms(&cfg.Config)
	cfg.PublicKeyAuthAlgorithms = connector.PublicKeyAlgorithms
	cfg.AddHostKey(signer)

	sc, chans, inReqs, err := ssh.NewServerConn(conn, cfg)
	tmu.Lock()
	stopped := timer.Stop()
	tmu.Unlock()
	if !stopped && err == nil {
		// the timer fired just after a successful handshake
		_ = sc.Close()
		return
	}
	if err != nil {
		_ = ch.Close()
		var ae *ssh.ServerAuthError
		if !errors.As(err, &ae) {
			i.o.Logger.Debug("intercept: inner handshake", "target", name, "err", err)
		}
		return
	}
	stop := context.AfterFunc(ctx, func() { _ = sc.Close() })
	defer stop()
	h.ServeInner(ctx, sc, chans, inReqs, name)
	_ = sc.Close()
}

// HostPort is a helper for messages: "<name><suffix>:22".
func (i *Interceptor) HostPort(name string) string {
	return net.JoinHostPort(name+i.o.Suffix, strconv.Itoa(22))
}
