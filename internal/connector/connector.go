// Package connector is Ferret's SSH client towards targets (spec §3.4): host key verification
// (pinned fingerprints or a trusted host CA), authentication with per-connection target
// certificates, stored keys or passwords, and the restricted algorithm set.
package connector

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/devpatf/ferret/internal/audit"
	"github.com/devpatf/ferret/internal/core"
	"github.com/devpatf/ferret/internal/secrets"
)

// Algorithms used on both sides (spec §3.4). No SHA-1, no CBC.
var (
	KeyExchanges = []string{ssh.KeyExchangeMLKEM768X25519, ssh.KeyExchangeCurve25519}
	Ciphers      = []string{ssh.CipherChaCha20Poly1305, ssh.CipherAES256GCM}
	// MACs are unused with the AEAD ciphers above but must not fall back to SHA-1.
	MACs = []string{ssh.HMACSHA256ETM, ssh.HMACSHA512ETM}
	// PublicKeyAlgorithms are the accepted user/host key signature algorithms.
	PublicKeyAlgorithms = []string{
		ssh.KeyAlgoED25519, ssh.KeyAlgoSKED25519,
		ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521, ssh.KeyAlgoSKECDSA256,
		ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256,
	}
	plainHostKeyAlgos = []string{
		ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521,
		ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256,
	}
	certHostKeyAlgos = []string{
		ssh.CertAlgoED25519v01, ssh.CertAlgoECDSA256v01, ssh.CertAlgoECDSA384v01, ssh.CertAlgoECDSA521v01,
		ssh.CertAlgoRSASHA512v01, ssh.CertAlgoRSASHA256v01,
	}
)

// ApplyAlgorithms restricts an ssh.Config to Ferret's algorithm set.
func ApplyAlgorithms(c *ssh.Config) {
	c.KeyExchanges = append([]string(nil), KeyExchanges...)
	c.Ciphers = append([]string(nil), Ciphers...)
	c.MACs = append([]string(nil), MACs...)
}

// ClientVersion is announced to targets.
const ClientVersion = "SSH-2.0-Ferret"

// Errors returned by Connect.
var (
	ErrHostKeyUnknown  = errors.New("connector: target has neither a pinned host key nor a trusted host CA (run a connection test and pin the key)")
	ErrHostKeyMismatch = errors.New("connector: target host key does not match (possible man-in-the-middle)")
	ErrNoSecret        = errors.New("connector: target has no stored credential")
)

// CA issues per-connection target certificates (*ca.Authority).
type CA interface {
	IssueTargetCert(pub ssh.PublicKey, login, sessionID string, perms core.Permissions, sourceAddrs []string, ttl time.Duration) (*ssh.Certificate, error)
}

// Options configure a Connector.
type Options struct {
	CA        CA
	Box       *secrets.Box
	Audit     audit.Emitter
	EgressIPs []string      // source-address for target certificates
	CertTTL   time.Duration // 0 = config.TargetCertTTL
	// Dial opens the TCP connection (tests); default net.Dialer.
	Dial             func(ctx context.Context, network, addr string) (net.Conn, error)
	DialTimeout      time.Duration // default 10s
	HandshakeTimeout time.Duration // default 20s
	Logger           *slog.Logger
}

// Connector dials targets.
type Connector struct {
	o Options
}

func New(o Options) *Connector {
	if o.DialTimeout <= 0 {
		o.DialTimeout = 10 * time.Second
	}
	if o.HandshakeTimeout <= 0 {
		o.HandshakeTimeout = 20 * time.Second
	}
	if o.Dial == nil {
		d := &net.Dialer{Timeout: o.DialTimeout, KeepAlive: 30 * time.Second}
		o.Dial = d.DialContext
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	return &Connector{o: o}
}

// Request describes one upstream connection.
type Request struct {
	Target    *core.Target
	Login     string
	SessionID string
	// Permissions of the deciding policy; they bound the target certificate's extensions.
	Permissions core.Permissions
	// Actor is used for the audit events emitted while connecting.
	Actor audit.Actor
}

// Connect opens an authenticated SSH client connection to the target. Host keys are verified
// strictly; a mismatch is audited with severity high.
func (c *Connector) Connect(ctx context.Context, r Request) (*ssh.Client, error) {
	t := r.Target
	if t == nil || r.Login == "" {
		return nil, errors.New("connector: target and login are required")
	}
	if len(t.HostKeyPins) == 0 && strings.TrimSpace(t.HostCA) == "" {
		return nil, ErrHostKeyUnknown
	}
	auth, err := c.authMethods(ctx, r)
	if err != nil {
		return nil, err
	}
	hv := &hostVerifier{target: t}
	cfg := &ssh.ClientConfig{
		User:              r.Login,
		Auth:              auth,
		HostKeyCallback:   hv.check,
		HostKeyAlgorithms: hostKeyAlgorithms(t),
		ClientVersion:     ClientVersion,
		Timeout:           c.o.DialTimeout,
		BannerCallback:    func(string) error { return nil },
	}
	ApplyAlgorithms(&cfg.Config)
	client, err := c.dial(ctx, t.HostPort(), cfg)
	if hv.mismatch {
		c.emitMismatch(ctx, r, hv)
		return nil, ErrHostKeyMismatch
	}
	if err != nil {
		return nil, fmt.Errorf("connector: %s: %w", t.Name, err)
	}
	return client, nil
}

func (c *Connector) dial(ctx context.Context, addr string, cfg *ssh.ClientConfig) (*ssh.Client, error) {
	dctx, cancel := context.WithTimeout(ctx, c.o.DialTimeout)
	conn, err := c.o.Dial(dctx, "tcp", addr)
	cancel()
	if err != nil {
		return nil, err
	}
	// The handshake (incl. auth) must finish in time; ctx cancellation aborts it as well.
	_ = conn.SetDeadline(time.Now().Add(c.o.HandshakeTimeout))
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	sc, chans, reqs, err := ssh.NewClientConn(conn, addr, cfg)
	if !stop() {
		if err == nil {
			sc.Close()
		}
		conn.Close()
		if err == nil {
			err = ctx.Err()
		}
		return nil, err
	}
	if err != nil {
		conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return ssh.NewClient(sc, chans, reqs), nil
}

func (c *Connector) emitMismatch(ctx context.Context, r Request, hv *hostVerifier) {
	_, err := c.o.Audit.Emit(ctx, audit.Event{
		Type: audit.THostKeyMismatch, Severity: audit.SevHigh, Actor: r.Actor, Session: r.SessionID,
		Subject: &audit.Subject{Kind: "target", ID: r.Target.ID, Name: r.Target.Name, Login: r.Login},
		Outcome: audit.OutcomeDenied,
		Data: map[string]any{
			"address": r.Target.HostPort(), "presented": hv.presentedFP, "key_type": hv.presentedType,
			"pinned": r.Target.HostKeyPins, "reason": hv.reason,
		},
	})
	if err != nil {
		c.o.Logger.Error("audit hostkey.mismatch", "err", err)
	}
}

func (c *Connector) authMethods(ctx context.Context, r Request) ([]ssh.AuthMethod, error) {
	t := r.Target
	switch t.Auth {
	case core.TargetAuthCA, "":
		if c.o.CA == nil {
			return nil, errors.New("connector: no target CA configured")
		}
		if r.SessionID == "" {
			return nil, errors.New("connector: session id required for target certificates")
		}
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		signer, err := ssh.NewSignerFromKey(priv)
		if err != nil {
			return nil, err
		}
		cert, err := c.o.CA.IssueTargetCert(signer.PublicKey(), r.Login, r.SessionID, r.Permissions, c.o.EgressIPs, c.o.CertTTL)
		if err != nil {
			return nil, err
		}
		exts := make([]string, 0, len(cert.Extensions))
		for k := range cert.Extensions {
			exts = append(exts, k)
		}
		// Audit before use (fail closed).
		if _, err := c.o.Audit.Emit(ctx, audit.Event{
			Type: audit.TCertIssued, Severity: audit.SevInfo, Actor: r.Actor, Session: r.SessionID,
			Subject: &audit.Subject{Kind: "target", ID: t.ID, Name: t.Name, Login: r.Login},
			Outcome: audit.OutcomeSuccess,
			Data: map[string]any{
				"kind": "target", "serial": fmt.Sprint(cert.Serial), "principals": cert.ValidPrincipals,
				"valid_before": time.Unix(int64(cert.ValidBefore), 0).UTC().Format(time.RFC3339),
				"extensions":   exts, "source_address": cert.CriticalOptions["source-address"],
			},
		}); err != nil {
			return nil, fmt.Errorf("connector: audit: %w", err)
		}
		cs, err := ssh.NewCertSigner(cert, signer)
		if err != nil {
			return nil, err
		}
		return []ssh.AuthMethod{ssh.PublicKeys(cs)}, nil
	case core.TargetAuthKey:
		secret, err := c.secret(t)
		if err != nil {
			return nil, err
		}
		signer, err := ssh.ParsePrivateKey(secret)
		wipe(secret)
		if err != nil {
			return nil, fmt.Errorf("connector: stored key of %s: %w", t.Name, err)
		}
		return []ssh.AuthMethod{ssh.PublicKeys(signer)}, nil
	case core.TargetAuthPassword:
		secret, err := c.secret(t)
		if err != nil {
			return nil, err
		}
		pw := string(secret)
		wipe(secret)
		return []ssh.AuthMethod{
			ssh.Password(pw),
			// Many legacy devices only offer keyboard-interactive for passwords.
			ssh.KeyboardInteractive(func(_, _ string, questions []string, echos []bool) ([]string, error) {
				ans := make([]string, len(questions))
				for i := range questions {
					if !echos[i] {
						ans[i] = pw
					}
				}
				return ans, nil
			}),
		}, nil
	}
	return nil, fmt.Errorf("connector: unknown auth method %q", t.Auth)
}

func (c *Connector) secret(t *core.Target) ([]byte, error) {
	if len(t.SecretEnc) == 0 {
		return nil, ErrNoSecret
	}
	if c.o.Box == nil {
		return nil, errors.New("connector: no secrets box")
	}
	return c.o.Box.Open("target-secret:"+t.ID, t.SecretEnc)
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func hostKeyAlgorithms(t *core.Target) []string {
	if strings.TrimSpace(t.HostCA) != "" {
		return append(append([]string(nil), certHostKeyAlgos...), plainHostKeyAlgos...)
	}
	return append([]string(nil), plainHostKeyAlgos...)
}

// hostVerifier checks the presented host key against pins or the target's host CA.
type hostVerifier struct {
	target        *core.Target
	probe         bool // accept anything, only record (TestTarget)
	presented     ssh.PublicKey
	presentedFP   string
	presentedType string
	trusted       bool
	pinned        bool
	mismatch      bool
	reason        string
}

func (h *hostVerifier) check(hostname string, remote net.Addr, key ssh.PublicKey) error {
	h.presented = key
	plain := key
	if cert, ok := key.(*ssh.Certificate); ok {
		plain = cert.Key
	}
	h.presentedFP = ssh.FingerprintSHA256(plain)
	h.presentedType = key.Type()
	if matchPin(h.target.HostKeyPins, h.presentedFP) {
		h.trusted, h.pinned = true, true
		return nil
	}
	if cert, ok := key.(*ssh.Certificate); ok && strings.TrimSpace(h.target.HostCA) != "" {
		if err := h.checkCert(hostname, remote, cert); err == nil {
			h.trusted = true
			return nil
		} else {
			h.reason = "host certificate: " + err.Error()
		}
	}
	if h.reason == "" {
		h.reason = "host key not pinned"
	}
	if len(h.target.HostKeyPins) > 0 || strings.TrimSpace(h.target.HostCA) != "" {
		h.mismatch = true
	}
	if h.probe {
		// The probe never authenticates against an unverified host; stop after key exchange.
		return errProbeDone
	}
	return ErrHostKeyMismatch
}

var errProbeDone = errors.New("probe: host key captured")

func (h *hostVerifier) checkCert(hostname string, remote net.Addr, cert *ssh.Certificate) error {
	caKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(h.target.HostCA))
	if err != nil {
		return fmt.Errorf("invalid host_ca: %w", err)
	}
	checker := &ssh.CertChecker{
		IsHostAuthority: func(auth ssh.PublicKey, _ string) bool { return bytes.Equal(auth.Marshal(), caKey.Marshal()) },
	}
	// Host certificates name the DNS name of the target; we dial by address.
	return checker.CheckHostKey(hostname, remote, cert)
}

func matchPin(pins []string, fp string) bool {
	ok := 0
	for _, p := range pins {
		p = strings.TrimSpace(p)
		if len(p) == len(fp) {
			ok |= subtle.ConstantTimeCompare([]byte(p), []byte(fp))
		}
	}
	return ok == 1
}
