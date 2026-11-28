// Package sshd is Ferret's client-facing SSH server (spec §3, §4.2): user name grammar, the
// authentication flows (keys, user certificates, browser confirmation, tickets, step-up), rate
// limits, the target picker, ProxyJump interception and the web terminal entry point.
package sshd

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/devpatf/ferret/internal/audit"
	"github.com/devpatf/ferret/internal/ca"
	"github.com/devpatf/ferret/internal/config"
	"github.com/devpatf/ferret/internal/connector"
	"github.com/devpatf/ferret/internal/core"
	"github.com/devpatf/ferret/internal/intercept"
	"github.com/devpatf/ferret/internal/policy"
	"github.com/devpatf/ferret/internal/proxy"
	"github.com/devpatf/ferret/internal/secrets"
	"github.com/devpatf/ferret/internal/store"
)

// ServerVersion is announced to clients.
const ServerVersion = "SSH-2.0-Ferret"

// HostKeyFile is Ferret's own host key below data_dir (OpenSSH format, mode 0600).
const HostKeyFile = "host_ed25519_key"

// Approvals is the browser confirmation service (contracts §4.5, implemented by internal/auth).
type Approvals interface {
	Begin(ctx context.Context, req core.LoginApprovalRequest) (*core.LoginApproval, error)
	// Wait blocks until approved (returns the approving identity), denied/expired (error) or ctx done.
	Wait(ctx context.Context, id string) (*core.Identity, error)
	Cancel(id string)
}

// Options wire the server (contracts §4.4). Limits, Now and DialTarget are optional.
type Options struct {
	Config    *config.Config
	Store     *store.Store
	Authz     *policy.Engine // incl. AuthorizeTicket
	Audit     audit.Emitter
	Delivery  audit.DeliveryGate
	Recorder  core.Recorder
	Registry  core.SessionRegistry
	CA        *ca.Authority
	Approvals Approvals // browser confirmation, see 4.5 (nil disables browser login)
	Box       *secrets.Box
	Logger    *slog.Logger

	Limits Limits
	Now    func() time.Time
	// DialTarget overrides how target TCP connections are opened (tests).
	DialTarget func(ctx context.Context, network, addr string) (net.Conn, error)
}

// Server is the SSH frontend.
type Server struct {
	o       Options
	cfg     *config.Config
	log     *slog.Logger
	limits  Limits
	now     func() time.Time
	hostKey ssh.Signer
	conn    *connector.Connector
	icpt    *intercept.Interceptor
	deps    *proxy.Deps
	trusted []netip.Prefix

	ipLim, userLim, apprLim *limiter
	apprRate                *bucket // browser logins started in total
	unauth, pendingAppr     *slots  // unauthenticated connections, pending browser logins

	mu        sync.Mutex
	conns     map[net.Conn]struct{}
	hostCert  ssh.Signer
	certUntil time.Time
	certCA    string
	limitLog  map[string]*limitNote

	wg sync.WaitGroup
}

// New creates the server and loads (or creates) Ferret's host key.
func New(o Options) (*Server, error) {
	switch {
	case o.Config == nil, o.Store == nil, o.Authz == nil, o.Audit == nil, o.Recorder == nil, o.CA == nil:
		return nil, errors.New("sshd: config, store, authz, audit, recorder and ca are required")
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	s := &Server{
		o: o, cfg: o.Config, log: o.Logger.With("component", "sshd"), limits: o.Limits.withDefaults(), now: o.Now,
		conns: map[net.Conn]struct{}{}, limitLog: map[string]*limitNote{},
		trusted: o.Config.TrustedProxyPrefixes(),
	}
	s.unauth = newSlots(s.limits.MaxUnauthPerIP, s.limits.MaxUnauth)
	s.pendingAppr = newSlots(s.limits.MaxPendingApprovalsPerIP, s.limits.MaxPendingApprovals)
	s.apprRate = newBucket(s.limits.ApprovalsTotal, s.limits.Window, s.now)
	s.ipLim = newLimiter(s.limits.IPFailures, s.limits.Window, s.limits.Lockout, s.now)
	s.userLim = newLimiter(s.limits.UserFailures, s.limits.Window, s.limits.Lockout, s.now)
	s.apprLim = newLimiter(s.limits.ApprovalsPerIP, s.limits.Window, s.limits.Window, s.now)
	key, err := loadOrCreateHostKey(o.Config.Path(HostKeyFile))
	if err != nil {
		return nil, err
	}
	s.hostKey = key
	s.conn = connector.New(connector.Options{
		CA: o.CA, Box: o.Box, Audit: o.Audit, EgressIPs: o.Config.EgressIPs, CertTTL: config.TargetCertTTL,
		Dial: o.DialTarget, Logger: s.log,
	})
	s.icpt = intercept.New(intercept.Options{
		HostKey: key, CA: o.CA, Suffix: o.Config.JumpSuffix, Version: ServerVersion,
		HandshakeTimeout: s.limits.HandshakeTimeout, Logger: s.log, Now: s.now,
	})
	s.deps = &proxy.Deps{
		Store: o.Store, Authz: o.Authz, Audit: o.Audit, Delivery: o.Delivery, Recorder: o.Recorder,
		Registry: o.Registry, Upstream: s.conn, Logger: s.log, Now: s.now,
	}
	if _, err := s.hostSigner(); err != nil {
		return nil, fmt.Errorf("sshd: host certificate: %w", err)
	}
	return s, nil
}

// HostPublicKey returns Ferret's host key.
func (s *Server) HostPublicKey() ssh.PublicKey { return s.hostKey.PublicKey() }

// loadOrCreateHostKey reads the OpenSSH private key at path or generates an Ed25519 key (0600).
func loadOrCreateHostKey(path string) (ssh.Signer, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		block, err := ssh.MarshalPrivateKey(priv, "ferret-host")
		if err != nil {
			return nil, err
		}
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return nil, fmt.Errorf("sshd: create host key: %w", err)
		}
		if _, err := f.Write(pem.EncodeToMemory(block)); err != nil {
			f.Close()
			return nil, err
		}
		if err := f.Sync(); err != nil {
			f.Close()
			return nil, err
		}
		if err := f.Close(); err != nil {
			return nil, err
		}
		return ssh.NewSignerFromKey(priv)
	}
	if err != nil {
		return nil, fmt.Errorf("sshd: read host key: %w", err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("sshd: host key %s is accessible by group/others (mode %o); chmod 600", path, fi.Mode().Perm())
	}
	signer, err := ssh.ParsePrivateKey(data)
	if err != nil {
		return nil, fmt.Errorf("sshd: parse host key: %w", err)
	}
	return signer, nil
}

// hostSigner returns the certificate signer for Ferret's own host name (renewed before expiry
// and after a host CA rotation).
func (s *Server) hostSigner() (ssh.Signer, error) {
	caFP := ssh.FingerprintSHA256(s.o.CA.HostCAPublicKey())
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.hostCert != nil && s.certCA == caFP && now.Before(s.certUntil) {
		return s.hostCert, nil
	}
	host := s.cfg.SSHHost()
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	const ttl = 30 * 24 * time.Hour
	cert, err := s.o.CA.IssueHostCert(s.hostKey.PublicKey(), []string{host}, ttl)
	if err != nil {
		return nil, err
	}
	signer, err := ssh.NewCertSigner(cert, s.hostKey)
	if err != nil {
		return nil, err
	}
	s.hostCert, s.certCA, s.certUntil = signer, caFP, now.Add(ttl-7*24*time.Hour)
	return signer, nil
}

// Serve accepts connections until ctx is canceled, then closes all connections and waits for
// their goroutines.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	stop := context.AfterFunc(ctx, func() { ln.Close() })
	defer stop()
	var backoff time.Duration
	var err error
	for {
		var c net.Conn
		c, err = ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				err = nil
				break
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() || errors.Is(err, os.ErrDeadlineExceeded) {
				backoff = min(max(2*backoff, 5*time.Millisecond), time.Second)
				time.Sleep(backoff)
				continue
			}
			break
		}
		backoff = 0
		s.track(c, true)
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer s.track(c, false)
			s.handleConn(ctx, c)
		}()
	}
	s.mu.Lock()
	for c := range s.conns {
		c.Close()
	}
	s.mu.Unlock()
	s.wg.Wait()
	return err
}

func (s *Server) track(c net.Conn, add bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if add {
		s.conns[c] = struct{}{}
	} else {
		delete(s.conns, c)
	}
}

func (s *Server) trustedProxy(a net.Addr) bool {
	ip := addrIP(a)
	for _, p := range s.trusted {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

func (s *Server) handleConn(ctx context.Context, raw net.Conn) {
	defer raw.Close()
	conn := raw
	if s.cfg.Listen.ProxyProtocol && s.trustedProxy(raw.RemoteAddr()) {
		src, err := readProxyV2(raw, 5*time.Second)
		if err != nil {
			s.log.Warn("PROXY protocol header", "peer", raw.RemoteAddr().String(), "err", err)
			return
		}
		if src != nil {
			conn = &proxiedConn{Conn: raw, remote: src}
		}
	}
	ip := addrIP(conn.RemoteAddr())
	src := sourceKey(ip)
	if s.ipLim.blocked(src.String()) {
		s.rateLimited(ctx, ip, "rate limited")
		return
	}
	if !s.unauth.acquire(src) {
		s.rateLimited(ctx, ip, "rate limited")
		return
	}
	released := false
	release := func() {
		if !released {
			released = true
			s.unauth.release(src)
		}
	}
	defer release()
	st := &connState{srv: s, raw: conn, ip: ip, src: src, ctx: ctx, reported: map[string]bool{},
		deadline: s.now().Add(s.limits.HandshakeTimeout)}
	_ = conn.SetDeadline(st.deadline)
	sc, chans, reqs, err := ssh.NewServerConn(conn, s.serverConfig(st))
	release()
	if err != nil {
		st.connFailed()
		return
	}
	_ = conn.SetDeadline(time.Time{})
	stop := context.AfterFunc(ctx, func() { sc.Close() })
	defer stop()
	s.afterAuth(ctx, sc, chans, reqs, st)
	_ = sc.Close()
}

const maxLimitNotes = 10000

type limitNote struct {
	last       time.Time
	suppressed int
}

// rateLimited audits a refusal by a limit. The first refusal per source /64 (or global key) and
// reason is always audited, further ones at most once per minute with the number of refusals
// suppressed in between, so a flood cannot fill the audit log.
func (s *Server) rateLimited(ctx context.Context, ip netip.Addr, reason string) {
	s.limitNotice(ctx, sourceKey(ip).String(), ip, reason, nil)
}

func (s *Server) limitNotice(ctx context.Context, key string, ip netip.Addr, reason string, extra map[string]any) {
	key = reason + "|" + key
	now := s.now()
	s.mu.Lock()
	n := s.limitLog[key]
	if n == nil && len(s.limitLog) >= maxLimitNotes {
		for k, v := range s.limitLog {
			if now.Sub(v.last) >= time.Minute {
				delete(s.limitLog, k)
			}
		}
		if len(s.limitLog) >= maxLimitNotes {
			// too many distinct sources at once: aggregate them all
			key = reason + "|*"
			n = s.limitLog[key]
		}
	}
	if n == nil {
		n = &limitNote{}
		s.limitLog[key] = n
	}
	if !n.last.IsZero() && now.Sub(n.last) < time.Minute {
		n.suppressed++
		s.mu.Unlock()
		return
	}
	suppressed := n.suppressed
	n.last, n.suppressed = now, 0
	s.mu.Unlock()
	data := map[string]any{"reason": reason, "transport": "ssh"}
	if suppressed > 0 {
		data["suppressed"] = suppressed
	}
	for k, v := range extra {
		data[k] = v
	}
	_, _ = s.o.Audit.Emit(ctx, audit.Event{
		Type: audit.TAuthFailure, Severity: audit.SevWarning, Outcome: audit.OutcomeDenied,
		Actor: audit.Actor{Kind: audit.ActorAnonymous, IP: ip.String()}, Data: data,
	})
}

func (s *Server) serverConfig(st *connState) *ssh.ServerConfig {
	cfg := &ssh.ServerConfig{
		MaxAuthTries:                6,
		PublicKeyCallback:           st.publicKey,
		VerifiedPublicKeyCallback:   st.verifiedPublicKey,
		KeyboardInteractiveCallback: st.keyboardInteractive,
		BannerCallback:              st.banner,
		ServerVersion:               ServerVersion,
		PublicKeyAuthAlgorithms:     connector.PublicKeyAlgorithms,
	}
	connector.ApplyAlgorithms(&cfg.Config)
	cfg.AddHostKey(s.hostKey)
	if hs, err := s.hostSigner(); err == nil {
		cfg.AddHostKey(hs)
	} else {
		s.log.Error("host certificate", "err", err)
	}
	return cfg
}

// setting reads a settings key with a default.
func (s *Server) settingBool(ctx context.Context, key string, def bool) bool {
	var v bool
	err := s.o.Store.GetSetting(ctx, key, &v)
	switch {
	case err == nil:
		return v
	case errors.Is(err, store.ErrNotFound):
		return def
	}
	s.log.Error("read setting", "key", key, "err", err)
	return false // fail closed
}
