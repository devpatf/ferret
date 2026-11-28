// Package api implements Ferret's HTTP API (contracts §5): REST under /api/v1, OIDC endpoints,
// SSE and WebSockets, health and metrics, and serves the embedded SPA for all other GET paths.
package api

import (
	"bufio"
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/crypto/ssh"

	"github.com/devpatf/ferret/internal/auth"
	"github.com/devpatf/ferret/internal/config"
	"github.com/devpatf/ferret/internal/core"
	"github.com/devpatf/ferret/internal/jit"
	"github.com/devpatf/ferret/internal/notify"
	"github.com/devpatf/ferret/internal/policy"
	"github.com/devpatf/ferret/internal/secrets"
	"github.com/devpatf/ferret/internal/store"
)

// Notifier is implemented by *notify.Notifier.
type Notifier interface {
	Notify(ctx context.Context, m notify.Message)
}

// Options wires the API server. Optional dependencies may be nil; the endpoints that need them
// then answer 503.
type Options struct {
	Config     *config.Config
	Store      *store.Store
	Box        *secrets.Box
	Auth       *auth.Service
	Approvals  *auth.Approvals
	JIT        *jit.Service
	Policy     *policy.Engine
	Audit      AuditLog
	Recordings Recordings   // optional
	CA         CA           // optional
	Terminals  Terminals    // optional
	Tester     TargetTester // optional
	Registry   core.SessionRegistry
	Notifier   Notifier     // optional
	UI         http.Handler // SPA (internal/webui); nil = 404
	// Metrics is the registry exposed at /metrics; nil creates one. Other components may register
	// their collectors on it.
	Metrics *prometheus.Registry
	Logger  *slog.Logger
	Now     func() time.Time
	// KnownHostsLine renders the @cert-authority line (ca.KnownHostsLine); nil uses a built-in
	// equivalent.
	KnownHostsLine func(hostCA ssh.PublicKey, jumpSuffix string) string
}

// Server is the HTTP API.
type Server struct {
	o       Options
	cfg     *config.Config
	st      *store.Store
	log     *slog.Logger
	now     func() time.Time
	origin  string // scheme://host of public_url
	host    string
	https   bool
	trusted []netip.Prefix
	metrics *metrics
	handler http.Handler

	mu        sync.Mutex
	lastTests map[string]lastTest // target id → last connection test
	cliCodes  map[string]*cliCode
}

type lastTest struct {
	fingerprint string
	at          time.Time
}

// New creates the server.
func New(o Options) (*Server, error) {
	if o.Config == nil || o.Store == nil || o.Auth == nil || o.Audit == nil || o.Box == nil {
		return nil, errors.New("api: Config, Store, Box, Auth and Audit are required")
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Policy == nil {
		o.Policy = policy.New(o.Store)
		o.Policy.ReservedLogins = o.Config.ReservedLogins
	}
	if o.Approvals == nil {
		o.Approvals = auth.NewApprovals(o.Auth)
	}
	if o.JIT == nil {
		o.JIT = jit.New(jit.Options{Config: o.Config, Store: o.Store, Authz: o.Policy, Audit: o.Audit, Notifier: o.Notifier, Registry: o.Registry, Logger: o.Logger})
	}
	if o.Metrics == nil {
		o.Metrics = prometheus.NewRegistry()
	}
	if o.KnownHostsLine == nil {
		o.KnownHostsLine = knownHostsLine
	}
	u, err := url.Parse(o.Config.PublicURL)
	if err != nil || u.Host == "" {
		return nil, errors.New("api: invalid public_url")
	}
	s := &Server{
		o: o, cfg: o.Config, st: o.Store, log: o.Logger, now: o.Now,
		origin: u.Scheme + "://" + u.Host, host: u.Host, https: u.Scheme == "https",
		trusted: o.Config.TrustedProxyPrefixes(), lastTests: map[string]lastTest{}, cliCodes: map[string]*cliCode{},
	}
	s.metrics = newMetrics(o.Metrics, s)
	s.handler = s.routes()
	return s, nil
}

// Handler returns the root handler.
func (s *Server) Handler() http.Handler { return s.handler }

// ServeHTTP implements http.Handler.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) { s.handler.ServeHTTP(w, r) }

// Run logs the first-run setup URL (if no user exists) and runs the API background jobs (OIDC
// revalidation, web session pruning, JIT expiry, dual-control expiry) until ctx is done.
func (s *Server) Run(ctx context.Context) error {
	// first start: log the one-time setup URL
	if _, err := s.o.Auth.InitSetup(ctx); err != nil {
		s.log.Error("setup token", "err", err)
	}
	var wg sync.WaitGroup
	wg.Add(3)
	go func() { defer wg.Done(); _ = s.o.Auth.Run(ctx) }()
	go func() { defer wg.Done(); _ = s.o.JIT.Run(ctx) }()
	go func() {
		defer wg.Done()
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				s.expireProposals(ctx)
				s.gcCLICodes()
			}
		}
	}()
	wg.Wait()
	return nil
}

// access describes who may call a route.
type access struct {
	roles     []string // any of; empty = any authenticated principal
	scopes    []string // token scopes accepted; empty = cookie sessions only
	reauth    bool     // requires an authentication within config.ReauthWindow (sessions only)
	enroll    bool     // allowed for MFA-enrollment sessions
	tokenOnly bool     // bearer tokens only (CLI certificate renewal)
}

func (s *Server) routes() http.Handler {
	r := chi.NewRouter()
	r.Use(s.recoverer, s.securityHeaders, s.instrument, s.limitBody, s.originCheck, s.identify)

	r.Get("/healthz", s.healthz)
	r.Get("/readyz", s.readyz)
	r.Handle("/metrics", s.metricsHandler())

	// OIDC browser endpoints
	r.Get("/auth/oidc/{provider}/start", s.oidcStart)
	r.Get("/auth/oidc/{provider}/callback", s.oidcCallback)
	r.Post("/auth/oidc/{provider}/backchannel-logout", s.oidcBackchannel)
	r.Get("/cli/login", s.cliLoginPage)

	anyUser := access{scopes: []string{"read", "cli"}}
	session := access{}
	enroll := access{enroll: true}
	admin := access{roles: []string{core.RoleAdmin}, scopes: []string{"read"}}
	auditor := access{roles: []string{core.RoleAuditor}, scopes: []string{"audit:read"}}
	staff := access{roles: []string{core.RoleAuditor, core.RoleAdmin}, scopes: []string{"read", "audit:read"}}

	r.Route("/api/v1", func(r chi.Router) {
		// public
		r.Get("/system", s.system)
		r.Get("/ca/{which}.pub", s.publicCAKey)
		r.Post("/auth/login", s.login)
		r.Post("/auth/mfa", s.mfa)
		r.Post("/auth/passkey/begin", s.passkeyBegin)
		r.Post("/auth/passkey/finish", s.passkeyFinish)
		r.Post("/setup/begin", s.setupBegin)
		r.Post("/setup/finish", s.setupFinish)
		r.Post("/cli/exchange", s.cliExchange)

		g := func(a access) chi.Router { return r.With(s.guard(a)) }

		g(enroll).Post("/auth/logout", s.logout)
		g(access{enroll: true, scopes: []string{"read", "cli"}}).Get("/me", s.me)
		g(enroll).Get("/me/mfa", s.listMFA)
		// adding a factor needs a re-auth (a stolen cookie must not yield a permanent passkey);
		// MFA-enrollment sessions are exempt (they were just created by the password step)
		addFactor := access{enroll: true, reauth: true}
		g(addFactor).Post("/me/mfa/totp/begin", s.totpBegin)
		g(addFactor).Post("/me/mfa/totp/finish", s.totpFinish)
		g(addFactor).Post("/me/mfa/webauthn/begin", s.waRegBegin)
		g(addFactor).Post("/me/mfa/webauthn/finish", s.waRegFinish)
		g(access{reauth: true}).Delete("/me/mfa/{id}", s.deleteMFA)

		g(session).Post("/auth/reauth", s.reauth)
		g(session).Post("/auth/webauthn/begin", s.sessionWebAuthnBegin)

		g(anyUser).Get("/me/keys", s.listKeys)
		g(session).Post("/me/keys", s.addKey)
		g(session).Delete("/me/keys/{id}", s.deleteKey)
		g(session).Get("/me/tokens", s.listTokens)
		g(access{reauth: true}).Post("/me/tokens", s.createToken)
		g(session).Delete("/me/tokens/{id}", s.deleteToken)
		g(anyUser).Get("/me/ssh-config", s.sshConfig)

		g(anyUser).Get("/my/targets", s.myTargets)
		g(anyUser).Get("/my/requests", s.myRequests)
		g(access{scopes: []string{"cli"}}).Post("/my/requests", s.createRequest)
		g(access{scopes: []string{"cli"}}).Post("/my/requests/{id}/cancel", s.cancelRequest)

		g(session).Get("/approvals/{code}", s.getApproval)
		g(session).Post("/approvals/{code}/approve", s.approveApproval)
		g(session).Post("/approvals/{code}/deny", s.denyApproval)

		g(access{scopes: []string{"read", "requests:decide"}}).Get("/requests", s.listRequests)
		g(access{scopes: []string{"requests:decide"}}).Post("/requests/{id}/decide", s.decideRequest)
		g(anyUser).Get("/grants", s.listGrants)
		g(access{scopes: []string{"requests:decide", "cli"}}).Post("/grants/{id}/revoke", s.revokeGrant)

		g(admin).Get("/tickets", s.listTickets)
		g(access{roles: []string{core.RoleAdmin}, scopes: []string{"targets:write"}}).Post("/tickets", s.createTicket)
		g(access{roles: []string{core.RoleAdmin}, scopes: []string{"targets:write"}}).Delete("/tickets/{id}", s.deleteTicket)

		g(access{scopes: []string{"read", "audit:read"}}).Get("/sessions", s.listSessions)
		g(access{scopes: []string{"read", "audit:read"}}).Get("/sessions/{id}", s.getSession)
		g(access{roles: []string{core.RoleAdmin}}).Post("/sessions/{id}/terminate", s.terminateSession)
		g(access{roles: []string{core.RoleAuditor, core.RoleAdmin}}).Get("/sessions/{id}/live", s.liveSession)
		g(staff).Get("/sessions/{id}/recording", s.recording)
		g(staff).Get("/sessions/{id}/recording/events", s.recordingEvents)
		g(staff).Get("/sessions/{id}/recording/verify", s.recordingVerify)
		g(staff).Get("/recordings/search", s.searchRecordings)
		g(session).Get("/terminal", s.terminal)

		g(auditor).Get("/audit/events", s.auditEvents)
		g(auditor).Get("/audit/events/{seq}", s.auditEvent)
		g(access{roles: []string{core.RoleAuditor}, reauth: true}).Post("/audit/export", s.auditExport)
		g(staff).Get("/integrity", s.integrity)
		g(access{roles: []string{core.RoleAuditor}, scopes: []string{"audit:read"}}).Post("/integrity/verify", s.integrityVerify)
		g(staff).Get("/integrity/checkpoints", s.checkpoints)

		tw := access{roles: []string{core.RoleAdmin}, scopes: []string{"targets:write"}}
		g(admin).Get("/targets", s.listTargets)
		g(tw).Post("/targets", s.createTarget)
		g(admin).Get("/targets/{id}", s.getTarget)
		g(tw).Put("/targets/{id}", s.updateTarget)
		g(tw).Patch("/targets/{id}", s.updateTarget)
		g(tw).Delete("/targets/{id}", s.deleteTarget)
		g(tw).Post("/targets/{id}/test", s.testTarget)
		g(tw).Post("/targets/{id}/pin", s.pinTarget)

		uw := access{roles: []string{core.RoleAdmin}, scopes: []string{"users:write"}}
		g(admin).Get("/users", s.listUsers)
		g(uw).Post("/users", s.createUser)
		g(admin).Get("/users/{id}", s.getUser)
		g(uw).Put("/users/{id}", s.updateUser)
		g(uw).Patch("/users/{id}", s.updateUser)
		g(access{roles: []string{core.RoleAdmin}, reauth: true}).Delete("/users/{id}", s.deleteUser)
		g(uw).Put("/users/{id}/roles", s.setUserRoles)
		g(uw).Post("/users/{id}/disable", s.disableUser)
		g(uw).Post("/users/{id}/enable", s.enableUser)

		g(admin).Get("/groups", s.listGroups)
		g(uw).Post("/groups", s.createGroup)
		g(admin).Get("/groups/{id}", s.getGroup)
		g(uw).Put("/groups/{id}", s.updateGroup)
		g(uw).Patch("/groups/{id}", s.updateGroup)
		g(uw).Delete("/groups/{id}", s.deleteGroup)
		g(uw).Put("/groups/{id}/members", s.setGroupMembers)
		g(uw).Put("/groups/{id}/roles", s.setGroupRoles)

		g(admin).Get("/identity-providers", s.listIdPs)
		g(admin).Get("/identity-providers/{id}/preview", s.previewIdP)

		pw := access{roles: []string{core.RoleAdmin}, scopes: []string{"policies:write"}}
		g(admin).Get("/policies", s.listPolicies)
		g(access{roles: []string{core.RoleAdmin}, scopes: []string{"read", "policies:write"}}).Post("/policies/simulate", s.simulate)
		g(pw).Post("/policies", s.createPolicy)
		g(admin).Get("/policies/{id}", s.getPolicy)
		g(pw).Put("/policies/{id}", s.updatePolicy)
		g(pw).Patch("/policies/{id}", s.updatePolicy)
		g(pw).Delete("/policies/{id}", s.deletePolicy)

		g(staff).Get("/settings", s.getSettings)
		g(access{roles: []string{core.RoleAdmin}}).Patch("/settings", s.patchSettings)
		g(access{roles: []string{core.RoleAuditor, core.RoleAdmin}}).Get("/dual-control", s.listProposals)
		g(access{roles: []string{core.RoleAuditor, core.RoleAdmin}, reauth: true}).Post("/dual-control/{id}/approve", s.approveProposal)
		g(access{roles: []string{core.RoleAuditor, core.RoleAdmin}}).Post("/dual-control/{id}/reject", s.rejectProposal)
		g(staff).Get("/ca", s.getCA)
		g(access{roles: []string{core.RoleAdmin}, reauth: true}).Post("/ca/rotate", s.rotateCA)
		g(staff).Get("/audit/sinks", s.getSinks)
		g(access{roles: []string{core.RoleAdmin}, reauth: true}).Put("/audit/sinks", s.putSinks)

		g(session).Post("/cli/authorize", s.cliAuthorize)
		g(access{scopes: []string{"cli"}, tokenOnly: true}).Post("/certs/user", s.certsUser)

		g(anyUser).Get("/events", s.events)

		r.NotFound(func(w http.ResponseWriter, r *http.Request) {
			writeErr(w, http.StatusNotFound, CodeNotFound, "no such endpoint")
		})
		r.MethodNotAllowed(func(w http.ResponseWriter, r *http.Request) {
			writeErr(w, http.StatusMethodNotAllowed, CodeBadRequest, "method not allowed")
		})
	})

	// everything else: the SPA (history routing)
	r.NotFound(s.spa)
	return r
}

func (s *Server) spa(w http.ResponseWriter, r *http.Request) {
	if (r.Method != http.MethodGet && r.Method != http.MethodHead) || s.o.UI == nil {
		writeErr(w, http.StatusNotFound, CodeNotFound, "not found")
		return
	}
	s.o.UI.ServeHTTP(w, r)
}

// ---------- middleware ----------

// CSP is the Content-Security-Policy for every response (no unsafe-inline).
const CSP = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; " +
	"object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"

func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		csp := CSP
		if s.https {
			csp = strings.Replace(csp, "connect-src 'self'", "connect-src 'self' wss://"+s.host, 1)
			h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		} else {
			csp = strings.Replace(csp, "connect-src 'self'", "connect-src 'self' ws://"+s.host, 1)
		}
		h.Set("Content-Security-Policy", csp)
		h.Set("X-Frame-Options", "DENY")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()")
		next.ServeHTTP(w, r)
	})
}

func (s *Server) limitBody(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Body != nil {
			r.Body = http.MaxBytesReader(w, r.Body, MaxBody)
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) recoverer(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if v := recover(); v != nil {
				if v == http.ErrAbortHandler {
					panic(v)
				}
				s.log.Error("panic in handler", "path", r.URL.Path, "panic", v)
				writeErr(w, http.StatusInternalServerError, CodeInternal, "internal error")
			}
		}()
		next.ServeHTTP(w, r)
	})
}

func safeMethod(m string) bool {
	return m == http.MethodGet || m == http.MethodHead || m == http.MethodOptions
}

// originCheck rejects cross-site state-changing requests (defence in depth on top of SameSite=Strict
// cookies and CSRF tokens). The OIDC back-channel endpoint is server-to-server and exempt.
func (s *Server) originCheck(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !safeMethod(r.Method) && !strings.HasSuffix(r.URL.Path, "/backchannel-logout") {
			if o := r.Header.Get("Origin"); o != "" && !strings.EqualFold(o, s.origin) {
				writeErr(w, http.StatusForbidden, CodeForbidden, "cross-origin request rejected")
				return
			}
			if r.Header.Get("Sec-Fetch-Site") == "cross-site" {
				writeErr(w, http.StatusForbidden, CodeForbidden, "cross-site request rejected")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// statusWriter records the status code; it supports Flush (SSE) and Hijack (WebSockets).
type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}

func (w *statusWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *statusWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	h, ok := w.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("hijack not supported")
	}
	w.status = http.StatusSwitchingProtocols
	return h.Hijack()
}

func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
