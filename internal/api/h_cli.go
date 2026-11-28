package api

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/devpatf/ferret/internal/audit"
	"github.com/devpatf/ferret/internal/auth"
	"github.com/devpatf/ferret/internal/config"
	"github.com/devpatf/ferret/internal/core"
	"github.com/devpatf/ferret/internal/ids"
)

// CLICodeTTL bounds the time between browser consent and code exchange.
var CLICodeTTL = 2 * time.Minute

type cliCode struct {
	userID    string
	method    string
	acr       string
	amr       []string
	challenge string
	expires   time.Time
}

var (
	stateRe     = regexp.MustCompile(`^[A-Za-z0-9_-]{16,128}$`)
	challengeRe = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
)

type cliParams struct {
	Port                int    `json:"port"`
	State               string `json:"state"`
	CodeChallenge       string `json:"code_challenge"`
	CodeChallengeMethod string `json:"code_challenge_method"`
}

func (p *cliParams) validate() error {
	if p.Port < 1024 || p.Port > 65535 {
		return badRequest("port must be 1024..65535")
	}
	if !stateRe.MatchString(p.State) {
		return badRequest("invalid state")
	}
	if p.CodeChallengeMethod != "S256" || !challengeRe.MatchString(p.CodeChallenge) {
		return badRequest("code_challenge must be an S256 PKCE challenge")
	}
	return nil
}

// cliLoginPage validates the parameters and sends unauthenticated browsers to the login page; the
// SPA renders the consent page.
func (s *Server) cliLoginPage(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	port, _ := strconv.Atoi(q.Get("port"))
	p := cliParams{Port: port, State: q.Get("state"), CodeChallenge: q.Get("code_challenge"), CodeChallengeMethod: q.Get("code_challenge_method")}
	if err := p.validate(); err != nil {
		writeErr(w, http.StatusBadRequest, CodeBadRequest, err.Error())
		return
	}
	if pp := pr(r); pp.sess == nil || pp.sess.Enrollment() {
		http.Redirect(w, r, "/login?return_to="+url.QueryEscape(r.URL.RequestURI()), http.StatusFound)
		return
	}
	s.spa(w, r)
}

func (s *Server) cliAuthorize(w http.ResponseWriter, r *http.Request) {
	var p cliParams
	if err := decode(r, &p); err != nil {
		s.fail(w, r, err)
		return
	}
	if err := p.validate(); err != nil {
		s.fail(w, r, err)
		return
	}
	id := pr(r).id
	code := ids.HexToken(32)
	s.mu.Lock()
	s.cliCodes[ids.HashSecret(code)] = &cliCode{userID: id.UserID, method: id.Method, acr: id.ACR, amr: id.AMR, challenge: p.CodeChallenge, expires: s.now().Add(CLICodeTTL)}
	s.mu.Unlock()
	u := fmt.Sprintf("http://127.0.0.1:%d/callback?code=%s&state=%s", p.Port, url.QueryEscape(code), url.QueryEscape(p.State))
	writeJSON(w, http.StatusOK, map[string]string{"redirect_url": u})
}

func (s *Server) gcCLICodes() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, c := range s.cliCodes {
		if s.now().After(c.expires) {
			delete(s.cliCodes, k)
		}
	}
}

// PKCEChallenge computes the S256 challenge of a verifier.
func PKCEChallenge(verifier string) string {
	h := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

type certResponse struct {
	Certificate    string     `json:"certificate"`
	ValidBefore    time.Time  `json:"valid_before"`
	Token          string     `json:"token,omitempty"`
	TokenExpiresAt *time.Time `json:"token_expires_at,omitempty"`
	SSHHost        string     `json:"ssh_host,omitempty"`
	JumpSuffix     string     `json:"jump_suffix,omitempty"`
	KnownHostsLine string     `json:"known_hosts_line,omitempty"`
	User           *core.User `json:"user,omitempty"`
}

func (s *Server) issueCert(r *http.Request, id *core.Identity, pubStr string) (*ssh.Certificate, error) {
	if s.o.CA == nil {
		return nil, fmt.Errorf("certificate authority unavailable")
	}
	pub, _, err := ParseUserKey(pubStr)
	if err != nil {
		return nil, err
	}
	cert, err := s.o.CA.IssueUserCert(r.Context(), id, pub, config.UserCertTTL)
	if err != nil {
		return nil, err
	}
	// The certificate is only handed out once its issuance is audited.
	if err := s.emit(r, audit.Event{Type: audit.TCertIssued, Severity: audit.SevInfo, Actor: auditActorFor(id, pr(r).ip.String()),
		Subject: &audit.Subject{Kind: "user", ID: id.UserID, Name: id.UserName},
		Data: map[string]any{"kind": "user", "serial": cert.Serial, "key_id": cert.KeyId, "key_fp": ssh.FingerprintSHA256(pub),
			"principals": cert.ValidPrincipals, "valid_before": time.Unix(int64(cert.ValidBefore), 0).UTC()}}); err != nil {
		return nil, err
	}
	return cert, nil
}

func auditActorFor(id *core.Identity, ip string) audit.Actor {
	a := audit.Actor{Kind: audit.ActorUser, ID: id.UserID, Name: id.UserName, Auth: id.Method, ACR: id.ACR, IP: ip}
	if id.TokenID != "" {
		a.Auth = core.AuthAPIToken + ":" + id.TokenID
	}
	return a
}

func (s *Server) cliExchange(w http.ResponseWriter, r *http.Request) {
	p := pr(r)
	if !s.o.Auth.AllowIP(p.ip) {
		writeErr(w, http.StatusTooManyRequests, CodeRateLimited, "too many requests")
		return
	}
	var req struct {
		Code         string `json:"code"`
		CodeVerifier string `json:"code_verifier"`
		PublicKey    string `json:"public_key"`
	}
	if err := decode(r, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	key := ids.HashSecret(req.Code)
	s.mu.Lock()
	c, ok := s.cliCodes[key]
	delete(s.cliCodes, key) // single use, even on failure
	s.mu.Unlock()
	if !ok || s.now().After(c.expires) || len(req.CodeVerifier) < 43 || len(req.CodeVerifier) > 128 ||
		subtle.ConstantTimeCompare([]byte(PKCEChallenge(req.CodeVerifier)), []byte(c.challenge)) != 1 {
		writeErr(w, http.StatusBadRequest, CodeBadRequest, "invalid or expired code")
		return
	}
	u, err := s.st.GetUser(r.Context(), c.userID)
	if err != nil || !u.Active() {
		writeErr(w, http.StatusUnauthorized, CodeUnauthorized, "account unavailable")
		return
	}
	id, err := s.st.IdentityFor(r.Context(), u, c.method)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	id.ACR, id.AMR, id.SourceIP = c.acr, c.amr, p.ip
	cert, err := s.issueCert(r, id, req.PublicKey)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	tok, secret := s.newToken(u.ID, "ferret login", []string{ScopeCLI}, config.UserCertTTL)
	if err := s.emit(r, audit.Event{Type: audit.TTokenChanged, Actor: auditActorFor(id, p.ip.String()), Subject: &audit.Subject{Kind: "token", ID: tok.ID, Name: tok.Name},
		Data: map[string]any{"action": "created", "scopes": tok.Scopes, "expires_at": tok.ExpiresAt, "via": "cli_login"}}); err != nil {
		s.fail(w, r, err)
		return
	}
	if err := s.st.CreateAPIToken(r.Context(), tok); err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, certResponse{
		Certificate: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(cert))), ValidBefore: time.Unix(int64(cert.ValidBefore), 0).UTC(),
		Token: secret, TokenExpiresAt: tok.ExpiresAt, SSHHost: s.cfg.SSHHost(), JumpSuffix: s.cfg.JumpSuffix, KnownHostsLine: s.knownHosts(), User: u,
	})
}

// SSOFreshForCerts bounds the age of the last SSO login of an SSO user renewing a certificate with
// a `ferret login` token (the lifetime of the web session the login was made from).
var SSOFreshForCerts = config.WebSessionTTL

func (s *Server) certsUser(w http.ResponseWriter, r *http.Request) {
	var req struct {
		PublicKey string `json:"public_key"`
	}
	if err := decode(r, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	if u := pr(r).user; u.Source != core.SourceLocal && (u.LastSSOAt == nil || s.now().Sub(*u.LastSSOAt) > SSOFreshForCerts) {
		s.fail(w, r, fmt.Errorf("%w: your last SSO login is too old; run `ferret login` again", auth.ErrReauthRequired))
		return
	}
	cert, err := s.issueCert(r, pr(r).id, req.PublicKey)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, certResponse{Certificate: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(cert))), ValidBefore: time.Unix(int64(cert.ValidBefore), 0).UTC()})
}
