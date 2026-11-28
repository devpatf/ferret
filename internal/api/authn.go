package api

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/devpatf/ferret/internal/audit"
	"github.com/devpatf/ferret/internal/auth"
	"github.com/devpatf/ferret/internal/config"
	"github.com/devpatf/ferret/internal/core"
	"github.com/devpatf/ferret/internal/ids"
	"github.com/devpatf/ferret/internal/store"
)

// TokenPrefix marks API tokens.
const TokenPrefix = "fer_"

// Scopes of API tokens (spec §11, contracts §5).
var Scopes = []string{"read", "targets:write", "policies:write", "users:write", "audit:read", "audit:export", "requests:decide", ScopeMetrics, ScopeCLI}

// ScopeMetrics allows scraping /metrics (tokens of admins and auditors).
const ScopeMetrics = "metrics"

// ScopeCLI is the scope of `ferret login` tokens (never issued via /me/tokens).
const ScopeCLI = "cli"

// principal is the authenticated caller of a request.
type principal struct {
	ip      netip.Addr
	sess    *auth.Session   // cookie session (nil for tokens)
	token   *store.APIToken // bearer token (nil for sessions)
	user    *core.User
	id      *core.Identity
	authErr error // a presented credential was invalid
}

type ctxKey struct{}

func pr(r *http.Request) *principal {
	p, _ := r.Context().Value(ctxKey{}).(*principal)
	if p == nil {
		return &principal{}
	}
	return p
}

// identify resolves the session cookie or bearer token; it never rejects (guard does).
func (s *Server) identify(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := &principal{ip: clientIP(r, s.trusted)}
		if h := r.Header.Get("Authorization"); h != "" {
			s.identifyToken(r.Context(), p, h)
		} else if c, err := r.Cookie(auth.CookieName); err == nil && c.Value != "" {
			sess, err := s.o.Auth.Authenticate(r.Context(), c.Value, p.ip)
			if err == nil {
				p.sess, p.user, p.id = sess, sess.User, sess.Identity
				stripConflictingStaff(p.id)
			} else {
				p.authErr = err
				http.SetCookie(w, s.o.Auth.Cookie("", -1))
			}
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, p)))
	})
}

func (s *Server) identifyToken(ctx context.Context, p *principal, h string) {
	scheme, tok, ok := strings.Cut(h, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || !strings.HasPrefix(tok, TokenPrefix) {
		p.authErr = auth.ErrSessionInvalid
		return
	}
	t, err := s.st.GetAPITokenByHash(ctx, ids.HashSecret(tok))
	if err != nil || (t.ExpiresAt != nil && !s.now().Before(*t.ExpiresAt)) {
		p.authErr = auth.ErrSessionInvalid
		return
	}
	u, err := s.st.GetUser(ctx, t.UserID)
	if err != nil || !u.Active() {
		p.authErr = auth.ErrSessionInvalid
		return
	}
	id, err := s.st.IdentityFor(ctx, u, core.AuthAPIToken)
	if err != nil {
		p.authErr = err
		return
	}
	id.TokenID, id.Scopes, id.SourceIP = t.ID, t.Scopes, p.ip
	stripConflictingStaff(id)
	if t.LastUsedAt == nil || s.now().Sub(*t.LastUsedAt) > time.Minute {
		s.st.TouchAPIToken(ctx, t.ID, s.now())
	}
	p.token, p.user, p.id = t, u, id
}

func hasScope(have []string, want []string) bool {
	for _, w := range want {
		for _, h := range have {
			if h == w || (h == "cli" && w == "read") {
				return true
			}
		}
	}
	return false
}

// guard enforces authentication, CSRF, roles, token scopes, enrollment restriction and re-auth.
func (s *Server) guard(a access) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p := pr(r)
			if p.id == nil {
				writeErr(w, http.StatusUnauthorized, CodeUnauthorized, "not logged in")
				return
			}
			if a.tokenOnly && p.token == nil {
				writeErr(w, http.StatusForbidden, CodeForbidden, "this endpoint requires a CLI token")
				return
			}
			if p.token != nil {
				if len(a.scopes) == 0 || !hasScope(p.token.Scopes, a.scopes) {
					writeErr(w, http.StatusForbidden, CodeForbidden, "token scope does not permit this request")
					return
				}
			} else {
				if !safeMethod(r.Method) && !auth.CheckCSRF(p.sess, r.Header.Get("X-CSRF-Token")) {
					writeErr(w, http.StatusForbidden, CodeForbidden, "missing or invalid CSRF token")
					return
				}
				if p.sess.Enrollment() && !a.enroll {
					writeErr(w, http.StatusForbidden, CodeMFARequired, "enroll a second factor first")
					return
				}
			}
			if len(a.roles) > 0 {
				ok := false
				for _, role := range a.roles {
					if p.id.HasRole(role) {
						ok = true
					}
				}
				if !ok {
					writeErr(w, http.StatusForbidden, CodeForbidden, "insufficient role")
					return
				}
			}
			if a.reauth && !(a.enroll && p.sess != nil && p.sess.Enrollment()) {
				if p.sess == nil {
					writeErr(w, http.StatusForbidden, CodeReauth, "this action requires an interactive re-authentication")
					return
				}
				if !s.o.Auth.FreshAuth(p.sess, config.ReauthWindow) {
					writeErr(w, http.StatusForbidden, CodeReauth, "re-authenticate to continue")
					return
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}

// actor returns the audit actor of the request.
func (p *principal) actor() audit.Actor {
	a := auth.ActorFor(p.id)
	if p.ip.IsValid() {
		a.IP = p.ip.String()
	}
	return a
}

// emit writes an audit event for the request (adds token_id for token calls). Fail-closed: callers
// abort on error.
func (s *Server) emit(r *http.Request, e audit.Event) error {
	p := pr(r)
	if e.Actor.Kind == "" {
		e.Actor = p.actor()
	}
	if e.Severity == "" {
		e.Severity = audit.SevInfo
	}
	if e.Outcome == "" {
		e.Outcome = audit.OutcomeSuccess
	}
	if p.token != nil {
		if e.Data == nil {
			e.Data = map[string]any{}
		}
		e.Data["token_id"] = p.token.ID
	}
	_, err := s.o.Audit.Emit(r.Context(), e)
	if err != nil {
		s.log.Error("audit emit failed; action aborted", "type", e.Type, "err", err)
		return errAudit
	}
	return nil
}

var errAudit = errors.New("audit log unavailable")

// setSession writes the session cookie, removing the previous session of this browser.
func (s *Server) setSession(w http.ResponseWriter, r *http.Request, cookie string) {
	if p := pr(r); p.sess != nil {
		_ = s.st.DeleteWebSession(r.Context(), p.sess.Record.IDHash)
	}
	http.SetCookie(w, s.o.Auth.Cookie(cookie, config.WebSessionTTL))
}
