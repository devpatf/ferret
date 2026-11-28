package api

import (
	"crypto/rsa"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"golang.org/x/crypto/ssh"

	"github.com/devpatf/ferret/internal/audit"
	"github.com/devpatf/ferret/internal/auth"
	"github.com/devpatf/ferret/internal/config"
	"github.com/devpatf/ferret/internal/core"
	"github.com/devpatf/ferret/internal/ids"
	"github.com/devpatf/ferret/internal/store"
)

func isErr(err, target error) bool { return errors.Is(err, target) }

// ---------- SSH keys ----------

func (s *Server) listKeys(w http.ResponseWriter, r *http.Request) {
	keys, err := s.st.ListSSHKeys(r.Context(), pr(r).user.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, paginate(r, nonNil(keys)))
}

// ParseUserKey validates a user public key: ed25519, ecdsa or RSA ≥ 3072 bits; certificates are
// not accepted as keys.
func ParseUserKey(s string) (ssh.PublicKey, string, error) {
	pub, comment, _, _, err := ssh.ParseAuthorizedKey([]byte(strings.TrimSpace(s)))
	if err != nil {
		return nil, "", badRequest("invalid public key")
	}
	switch pub.Type() {
	case ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521, ssh.KeyAlgoSKED25519, ssh.KeyAlgoSKECDSA256:
	case ssh.KeyAlgoRSA:
		cpk, ok := pub.(ssh.CryptoPublicKey)
		if !ok {
			return nil, "", badRequest("invalid RSA key")
		}
		if rk, ok := cpk.CryptoPublicKey().(*rsa.PublicKey); !ok || rk.N.BitLen() < 3072 {
			return nil, "", badRequest("RSA keys must have at least 3072 bits")
		}
	default:
		return nil, "", badRequest("unsupported key type %s", pub.Type())
	}
	return pub, comment, nil
}

func (s *Server) addKey(w http.ResponseWriter, r *http.Request) {
	var req struct {
		PublicKey        string     `json:"public_key"`
		Comment          string     `json:"comment"`
		ExpiresAt        *time.Time `json:"expires_at"`
		SSOFreshnessDays int        `json:"sso_freshness_days"`
	}
	if err := decode(r, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	pub, comment, err := ParseUserKey(req.PublicKey)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if req.Comment == "" {
		req.Comment = comment
	}
	if req.SSOFreshnessDays < 0 || req.SSOFreshnessDays > 365 {
		s.fail(w, r, badRequest("sso_freshness_days must be 0..365"))
		return
	}
	if req.ExpiresAt != nil && !req.ExpiresAt.After(s.now()) {
		s.fail(w, r, badRequest("expires_at must be in the future"))
		return
	}
	u := pr(r).user
	k := &core.SSHKey{ID: ids.New(ids.Key), UserID: u.ID, Fingerprint: ssh.FingerprintSHA256(pub), PublicKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))),
		Comment: truncate(req.Comment, 128), ExpiresAt: req.ExpiresAt, SSOFreshnessDays: req.SSOFreshnessDays, CreatedAt: s.now().UTC()}
	if err := s.emit(r, audit.Event{Type: audit.TUserChanged, Subject: userSubject(u), Data: map[string]any{"action": "key.added", "fingerprint": k.Fingerprint, "key_id": k.ID}}); err != nil {
		s.fail(w, r, err)
		return
	}
	if err := s.st.AddSSHKey(r.Context(), k); err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, k)
}

func (s *Server) deleteKey(w http.ResponseWriter, r *http.Request) {
	u := pr(r).user
	id := chi.URLParam(r, "id")
	keys, err := s.st.ListSSHKeys(r.Context(), u.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	idx := slices.IndexFunc(keys, func(k *core.SSHKey) bool { return k.ID == id })
	if idx < 0 {
		s.fail(w, r, store.ErrNotFound)
		return
	}
	if err := s.emit(r, audit.Event{Type: audit.TUserChanged, Subject: userSubject(u), Data: map[string]any{"action": "key.removed", "fingerprint": keys[idx].Fingerprint, "key_id": id}}); err != nil {
		s.fail(w, r, err)
		return
	}
	if err := s.st.DeleteSSHKey(r.Context(), u.ID, id); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ---------- MFA ----------

func (s *Server) listMFA(w http.ResponseWriter, r *http.Request) {
	fs, err := s.st.ListMFAFactors(r.Context(), pr(r).user.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, fs)
}

func (s *Server) totpBegin(w http.ResponseWriter, r *http.Request) {
	e, err := s.o.Auth.BeginTOTP(r.Context(), pr(r).user)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, e)
}

// afterEnroll upgrades an enrollment session and answers with Me.
func (s *Server) afterEnroll(w http.ResponseWriter, r *http.Request, f *store.MFAFactor) {
	p := pr(r)
	if p.sess != nil && p.sess.Enrollment() {
		ns, cookie, err := s.o.Auth.UpgradeEnrollment(r.Context(), p.sess, p.ip, r.UserAgent())
		if err != nil {
			s.fail(w, r, err)
			return
		}
		if ns != nil {
			http.SetCookie(w, s.o.Auth.Cookie(cookie, config.WebSessionTTL))
			writeJSON(w, http.StatusOK, s.meFor(r, ns, ns.Identity, ns.User))
			return
		}
	}
	writeJSON(w, http.StatusOK, f)
}

func (s *Server) totpFinish(w http.ResponseWriter, r *http.Request) {
	var req struct {
		EnrollID string `json:"enroll_id"`
		Code     string `json:"code"`
		Name     string `json:"name"`
	}
	if err := decode(r, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	p := pr(r)
	f, err := s.o.Auth.FinishTOTP(r.Context(), p.id, p.user, req.EnrollID, req.Code, req.Name)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.afterEnroll(w, r, f)
}

func (s *Server) waRegBegin(w http.ResponseWriter, r *http.Request) {
	opts, err := s.o.Auth.BeginRegistration(r.Context(), pr(r).user)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, opts)
}

func (s *Server) waRegFinish(w http.ResponseWriter, r *http.Request) {
	var req struct {
		auth.Assertion
		Name string `json:"name"`
	}
	if err := decode(r, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	p := pr(r)
	f, err := s.o.Auth.FinishRegistration(r.Context(), p.id, p.user, &req.Assertion, req.Name)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.afterEnroll(w, r, f)
}

func (s *Server) deleteMFA(w http.ResponseWriter, r *http.Request) {
	p := pr(r)
	if err := s.o.Auth.DeleteFactor(r.Context(), p.id, p.user, chi.URLParam(r, "id")); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ---------- API tokens ----------

func (s *Server) listTokens(w http.ResponseWriter, r *http.Request) {
	ts, err := s.st.ListAPITokens(r.Context(), pr(r).user.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, paginate(r, ts))
}

// MaxTokenLifetime bounds API tokens.
const MaxTokenLifetime = 365 * 24 * time.Hour

func (s *Server) createToken(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name      string        `json:"name"`
		Scopes    []string      `json:"scopes"`
		ExpiresIn core.Duration `json:"expires_in"`
	}
	if err := decode(r, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" || len(req.Name) > 64 {
		s.fail(w, r, badRequest("name is required (max 64 characters)"))
		return
	}
	if len(req.Scopes) == 0 {
		s.fail(w, r, badRequest("at least one scope is required"))
		return
	}
	for _, sc := range req.Scopes {
		if !slices.Contains(Scopes, sc) {
			s.fail(w, r, badRequest("unknown scope %q", sc))
			return
		}
		if sc == ScopeCLI {
			// cli tokens can renew user certificates; they are only issued by `ferret login` (8 h)
			s.fail(w, r, badRequest("scope cli is only issued by `ferret login`"))
			return
		}
	}
	d := req.ExpiresIn.D()
	if d == 0 {
		d = 90 * 24 * time.Hour
	}
	if d < time.Minute || d > MaxTokenLifetime {
		s.fail(w, r, badRequest("expires_in must be between 1m and %s", MaxTokenLifetime))
		return
	}
	tok, secret := s.newToken(pr(r).user.ID, req.Name, req.Scopes, d)
	if err := s.emit(r, audit.Event{Type: audit.TTokenChanged, Severity: audit.SevNotice, Subject: &audit.Subject{Kind: "token", ID: tok.ID, Name: tok.Name},
		Data: map[string]any{"action": "created", "scopes": tok.Scopes, "expires_at": tok.ExpiresAt}}); err != nil {
		s.fail(w, r, err)
		return
	}
	if err := s.st.CreateAPIToken(r.Context(), tok); err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"token": tok, "secret": secret})
}

func (s *Server) newToken(userID, name string, scopes []string, ttl time.Duration) (*store.APIToken, string) {
	secret := TokenPrefix + ids.Secret(32)
	exp := s.now().UTC().Add(ttl)
	return &store.APIToken{ID: ids.New(ids.Token), UserID: userID, Name: name, Hash: ids.HashSecret(secret), Scopes: scopes, CreatedAt: s.now().UTC(), ExpiresAt: &exp}, secret
}

func (s *Server) deleteToken(w http.ResponseWriter, r *http.Request) {
	u := pr(r).user
	t, err := s.st.GetAPIToken(r.Context(), chi.URLParam(r, "id"))
	if err != nil || t.UserID != u.ID {
		s.fail(w, r, store.ErrNotFound)
		return
	}
	if err := s.emit(r, audit.Event{Type: audit.TTokenChanged, Subject: &audit.Subject{Kind: "token", ID: t.ID, Name: t.Name}, Data: map[string]any{"action": "deleted"}}); err != nil {
		s.fail(w, r, err)
		return
	}
	if err := s.st.DeleteAPIToken(r.Context(), u.ID, t.ID); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ---------- ssh config ----------

// knownHostsLine is the built-in equivalent of ca.KnownHostsLine.
func knownHostsLine(hostCA ssh.PublicKey, jumpSuffix string) string {
	if hostCA == nil {
		return ""
	}
	return fmt.Sprintf("@cert-authority *%s %s ferret-host-ca", jumpSuffix, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(hostCA))))
}

func (s *Server) knownHosts() string {
	if s.o.CA == nil {
		return ""
	}
	return s.o.KnownHostsLine(s.o.CA.HostCAPublicKey(), s.cfg.JumpSuffix)
}

// SSHConfig renders the ssh_config snippet for users.
func SSHConfig(sshHost, jumpSuffix, knownHosts string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Ferret – add to ~/.ssh/config\nHost *%s\n    ProxyJump %s\n    UserKnownHostsFile ~/.ssh/known_hosts.ferret\n\n", jumpSuffix, sshHost)
	if knownHosts != "" {
		fmt.Fprintf(&b, "# ~/.ssh/known_hosts.ferret\n%s\n", knownHosts)
	}
	return b.String()
}

func (s *Server) sshConfig(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="ferret-ssh-config"`)
	_, _ = w.Write([]byte(SSHConfig(s.cfg.SSHHost(), s.cfg.JumpSuffix, s.knownHosts())))
}

// ---------- helpers ----------

func userSubject(u *core.User) *audit.Subject {
	return &audit.Subject{Kind: "user", ID: u.ID, Name: u.Name}
}

func nonNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
