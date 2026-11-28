package auth

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/devpatf/ferret/internal/audit"
	"github.com/devpatf/ferret/internal/config"
	"github.com/devpatf/ferret/internal/core"
	"github.com/devpatf/ferret/internal/ids"
	"github.com/devpatf/ferret/internal/notify"
	"github.com/devpatf/ferret/internal/store"
)

// ErrSetupRequired rejects SSO logins before the first-run setup created the first administrator.
var ErrSetupRequired = fmt.Errorf("%w: first-run setup is not complete; create the first administrator first", ErrForbidden)

// OIDCBindCookie binds an authorization request to the browser that started it (login CSRF).
const OIDCBindCookie = "ferret_oidc"

const backchannelEvent = "http://schemas.openid.net/event/backchannel-logout"

// OIDC handles all configured OpenID Connect providers.
type OIDC struct {
	s      *Service
	client *http.Client

	mu        sync.Mutex
	providers map[string]*oidcProvider
	states    map[string]*oidcState
	jtis      map[string]time.Time
}

type oidcProvider struct {
	cfg      config.OIDCProvider
	op       *oidc.Provider
	verifier *oidc.IDTokenVerifier
	logout   *oidc.IDTokenVerifier
	oauth    *oauth2.Config
}

type oidcState struct {
	provider   string
	nonce      string
	verifier   string
	returnTo   string
	bind       string // sha256 of the bind cookie
	reauth     bool
	reauthUser string
	oldSession string // id hash of the session that started a re-auth
	started    time.Time
	expires    time.Time
}

// ProviderInfo is the public description of a provider.
type ProviderInfo struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

func newOIDC(s *Service, client *http.Client) *OIDC {
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	return &OIDC{s: s, client: client, providers: map[string]*oidcProvider{}, states: map[string]*oidcState{}, jtis: map[string]time.Time{}}
}

// Providers lists the configured providers.
func (o *OIDC) Providers() []ProviderInfo {
	out := []ProviderInfo{}
	for _, p := range o.s.cfg.OIDC {
		out = append(out, ProviderInfo{ID: p.ID, Name: p.Name})
	}
	return out
}

// ProviderConfig returns the configuration of a provider (nil if unknown).
func (o *OIDC) ProviderConfig(id string) *config.OIDCProvider {
	for i := range o.s.cfg.OIDC {
		if o.s.cfg.OIDC[i].ID == id {
			return &o.s.cfg.OIDC[i]
		}
	}
	return nil
}

func (o *OIDC) ctx(ctx context.Context) context.Context { return oidc.ClientContext(ctx, o.client) }

// provider returns an initialised provider (discovery happens lazily so that an unreachable IdP does
// not prevent Ferret from starting).
func (o *OIDC) provider(ctx context.Context, id string) (*oidcProvider, error) {
	o.mu.Lock()
	p, ok := o.providers[id]
	o.mu.Unlock()
	if ok {
		return p, nil
	}
	pc := o.ProviderConfig(id)
	if pc == nil {
		return nil, ErrNotFound
	}
	op, err := oidc.NewProvider(o.ctx(ctx), pc.Issuer)
	if err != nil {
		return nil, fmt.Errorf("oidc %s: discovery failed: %w", id, err)
	}
	secret, err := pc.SecretFor()
	if err != nil {
		return nil, fmt.Errorf("oidc %s: client secret: %w", id, err)
	}
	p = &oidcProvider{
		cfg:      *pc,
		op:       op,
		verifier: op.Verifier(&oidc.Config{ClientID: pc.ClientID, Now: o.s.now}),
		logout:   op.Verifier(&oidc.Config{ClientID: pc.ClientID, SkipExpiryCheck: true, Now: o.s.now}),
		oauth: &oauth2.Config{
			ClientID: pc.ClientID, ClientSecret: secret, Endpoint: op.Endpoint(), Scopes: pc.Scopes,
			RedirectURL: strings.TrimRight(o.s.cfg.PublicURL, "/") + "/auth/oidc/" + url.PathEscape(pc.ID) + "/callback",
		},
	}
	o.mu.Lock()
	o.providers[id] = p
	o.mu.Unlock()
	return p, nil
}

// SafeReturnTo accepts only same-origin absolute paths (no scheme, no host, no "//" or "/\").
func SafeReturnTo(s string) string {
	if s == "" || !strings.HasPrefix(s, "/") || strings.HasPrefix(s, "//") || strings.HasPrefix(s, "/\\") || strings.ContainsAny(s, "\r\n\t\\") {
		return "/"
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "" || u.Host != "" || u.User != nil {
		return "/"
	}
	return s
}

// StartResult is the redirect for /auth/oidc/{p}/start.
type StartResult struct {
	RedirectURL string
	BindCookie  *http.Cookie
}

// Start begins an authorization code flow with PKCE, state and nonce. current is the existing
// session for re-auth (may be nil).
func (o *OIDC) Start(ctx context.Context, providerID, returnTo string, reauth bool, current *Session) (*StartResult, error) {
	p, err := o.provider(ctx, providerID)
	if err != nil {
		return nil, err
	}
	if reauth && current == nil {
		return nil, ErrSessionInvalid
	}
	if o.s.SetupRequired(ctx) {
		return nil, ErrSetupRequired
	}
	bind := ids.HexToken(32)
	st := &oidcState{
		provider: providerID, nonce: ids.HexToken(16), verifier: oauth2.GenerateVerifier(), returnTo: SafeReturnTo(returnTo),
		bind: ids.HashSecret(bind), reauth: reauth, started: o.s.now(), expires: o.s.now().Add(10 * time.Minute),
	}
	if current != nil {
		st.oldSession = current.Record.IDHash
		if reauth {
			st.reauthUser = current.User.ID
		}
	}
	state := ids.HexToken(24)
	o.mu.Lock()
	o.gcLocked()
	o.states[state] = st
	o.mu.Unlock()
	opts := []oauth2.AuthCodeOption{oidc.Nonce(st.nonce), oauth2.S256ChallengeOption(st.verifier)}
	if reauth {
		opts = append(opts, oauth2.SetAuthURLParam("prompt", "login"), oauth2.SetAuthURLParam("max_age", "0"))
	}
	c := &http.Cookie{Name: OIDCBindCookie, Value: bind, Path: "/auth/oidc/", HttpOnly: true, Secure: !o.s.cfg.Dev,
		SameSite: http.SameSiteLaxMode, MaxAge: 600}
	return &StartResult{RedirectURL: p.oauth.AuthCodeURL(state, opts...), BindCookie: c}, nil
}

func (o *OIDC) gcLocked() {
	now := o.s.now()
	for k, v := range o.states {
		if now.After(v.expires) {
			delete(o.states, k)
		}
	}
	for k, t := range o.jtis {
		if now.Sub(t) > time.Hour {
			delete(o.jtis, k)
		}
	}
}

// CallbackResult is the outcome of a successful callback.
type CallbackResult struct {
	Session  *Session
	Cookie   string
	ReturnTo string
	Reauth   bool
	// OldSession is the id hash of the browser's previous session, which the caller has to drop.
	OldSession string
}

// Mapping is the result of applying a provider's claim mapping.
type Mapping struct {
	Username      string   `json:"username"`
	Email         string   `json:"email,omitempty"`
	EmailVerified bool     `json:"email_verified"`
	DisplayName   string   `json:"display_name,omitempty"`
	IdPGroups     []string `json:"idp_groups"`
	Groups        []string `json:"groups"`
	Roles         []string `json:"roles"`
	Allowed       bool     `json:"allowed"`
	DeniedReason  string   `json:"denied_reason,omitempty"`
}

var usernameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)

// MapClaims applies username/groups/role mapping and allowed_groups to claims.
func MapClaims(pc *config.OIDCProvider, claims map[string]any) *Mapping {
	m := &Mapping{IdPGroups: []string{}, Groups: []string{}, Roles: []string{}}
	m.Email = claimString(claims, "email")
	switch v := claims["email_verified"].(type) {
	case bool:
		m.EmailVerified = v
	case string:
		m.EmailVerified = strings.EqualFold(v, "true")
	}
	m.Username = claimString(claims, pc.UsernameClaim)
	if m.Username == "" && m.Email != "" && m.EmailVerified {
		// only a verified address may name the account (an unverified one is attacker-chosen)
		m.Username, _, _ = strings.Cut(m.Email, "@")
	}
	m.DisplayName = claimString(claims, "name")
	m.IdPGroups = claimStrings(claimPath(claims, pc.GroupsClaim))
	seenG, seenR := map[string]bool{}, map[string]bool{}
	for _, g := range m.IdPGroups {
		// IdP groups are namespaced by the provider ("corp:db-team") so that an IdP group can never
		// stand in for a local group or another provider's group of the same name; group_map maps
		// explicitly (unmapped groups are then ignored).
		fg := g
		if pc.ID != "" {
			fg = pc.ID + ":" + g
		}
		if len(pc.GroupMap) > 0 {
			var ok bool
			if fg, ok = pc.GroupMap[g]; !ok {
				fg = ""
			}
		}
		if fg != "" && !seenG[fg] {
			seenG[fg] = true
			m.Groups = append(m.Groups, fg)
		}
		if r, ok := pc.RoleMap[g]; ok && !seenR[r] {
			seenR[r] = true
			m.Roles = append(m.Roles, r)
		}
	}
	sort.Strings(m.Groups)
	sort.Strings(m.Roles)
	m.Allowed = true
	if !usernameRe.MatchString(m.Username) {
		m.Allowed, m.DeniedReason = false, "no usable username claim"
	} else if !groupsAllowed(pc, m.IdPGroups) {
		m.Allowed, m.DeniedReason = false, "not a member of an allowed group"
	}
	return m
}

// groupsAllowed applies allowed_groups (raw IdP group names) to the user's IdP groups.
func groupsAllowed(pc *config.OIDCProvider, idpGroups []string) bool {
	if len(pc.AllowedGroups) == 0 {
		return true
	}
	for _, a := range pc.AllowedGroups {
		if slices.Contains(idpGroups, a) {
			return true
		}
	}
	return false
}

// claimPath resolves a dotted path ("realm_access.roles") in a claims map.
func claimPath(claims map[string]any, path string) any {
	if path == "" {
		return nil
	}
	if v, ok := claims[path]; ok { // keys may contain dots (e.g. URL-style claim names)
		return v
	}
	var cur any = claims
	for _, part := range strings.Split(path, ".") {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = m[part]
	}
	return cur
}

func claimString(claims map[string]any, path string) string {
	s, _ := claimPath(claims, path).(string)
	return strings.TrimSpace(s)
}

func claimStrings(v any) []string {
	out := []string{}
	switch x := v.(type) {
	case string:
		for _, p := range strings.Split(x, ",") {
			if p = strings.TrimSpace(p); p != "" {
				out = append(out, p)
			}
		}
	case []any:
		for _, e := range x {
			if s, ok := e.(string); ok && strings.TrimSpace(s) != "" {
				out = append(out, strings.TrimSpace(s))
			}
		}
	case []string:
		out = append(out, x...)
	}
	return out
}

// Callback completes the flow: verifies state, browser binding, code (PKCE), ID token and nonce,
// maps claims, provisions/updates the user and creates a session.
func (o *OIDC) Callback(ctx context.Context, providerID, state, code, idpError, bindCookie string, ip netip.Addr, ua string) (*CallbackResult, error) {
	o.mu.Lock()
	st, ok := o.states[state]
	if ok {
		delete(o.states, state) // single use
	}
	o.mu.Unlock()
	fail := func(reason string, u *core.User, err error) (*CallbackResult, error) {
		a := audit.Actor{Kind: audit.ActorAnonymous, IP: ip.String(), Auth: core.AuthOIDC}
		if u != nil {
			a.Kind, a.ID, a.Name = audit.ActorUser, u.ID, u.Name
		}
		_, _ = o.s.emit(ctx, audit.Event{Type: audit.TAuthFailure, Severity: audit.SevNotice, Actor: a, Outcome: audit.OutcomeFailure,
			Data: map[string]any{"reason": reason, "channel": "web", "provider": providerID}})
		if err == nil {
			err = ErrInvalidCredentials
		}
		return nil, err
	}
	if !ok || st.provider != providerID || o.s.now().After(st.expires) {
		return fail("invalid_state", nil, nil)
	}
	if bindCookie == "" || subtle.ConstantTimeCompare([]byte(ids.HashSecret(bindCookie)), []byte(st.bind)) != 1 {
		return fail("browser_binding", nil, nil)
	}
	if idpError != "" {
		return fail("idp_error", nil, fmt.Errorf("%w: identity provider returned an error", ErrInvalidCredentials))
	}
	p, err := o.provider(ctx, providerID)
	if err != nil {
		return nil, err
	}
	tok, err := p.oauth.Exchange(o.ctx(ctx), code, oauth2.VerifierOption(st.verifier))
	if err != nil {
		return fail("code_exchange", nil, nil)
	}
	raw, _ := tok.Extra("id_token").(string)
	if raw == "" {
		return fail("no_id_token", nil, nil)
	}
	idt, err := p.verifier.Verify(o.ctx(ctx), raw)
	if err != nil {
		return fail("id_token_invalid", nil, nil)
	}
	if subtle.ConstantTimeCompare([]byte(idt.Nonce), []byte(st.nonce)) != 1 {
		return fail("nonce_mismatch", nil, nil)
	}
	claims := map[string]any{}
	if err := idt.Claims(&claims); err != nil {
		return fail("claims", nil, nil)
	}
	m := MapClaims(&p.cfg, claims)
	// First-run setup creates the first (local) administrator; an SSO user provisioned before that
	// would make the setup impossible.
	if o.s.SetupRequired(ctx) {
		return fail("setup_required", nil, ErrSetupRequired)
	}
	u, provisioned, err := o.resolveUser(ctx, &p.cfg, idt.Subject, m)
	if err != nil {
		return fail("provisioning", nil, err)
	}
	if !m.Allowed {
		return fail("not_allowed", u, fmt.Errorf("%w: %s", ErrForbidden, m.DeniedReason))
	}
	if !u.Active() {
		return fail("disabled", u, nil)
	}
	authTime := o.s.now().UTC()
	var flags []string
	if at, ok := claims["auth_time"].(float64); ok && at > 0 {
		authTime = time.Unix(int64(at), 0).UTC()
		if authTime.After(o.s.now()) {
			authTime = o.s.now().UTC()
		}
		flags = []string{FlagIdPAuthTime}
	} else if st.reauth && p.cfg.AssumeFreshReauth {
		// explicitly configured: the IdP prompts on prompt=login but does not send auth_time
		flags = []string{FlagIdPAuthTime}
	}
	if st.reauth {
		if u.ID != st.reauthUser {
			return fail("reauth_user_mismatch", u, fmt.Errorf("%w: re-authentication must use the same account", ErrForbidden))
		}
		// without an IdP-asserted auth_time nothing proves that the IdP authenticated the user again
		if len(flags) == 0 || authTime.Before(st.started.Add(-30*time.Second)) {
			return fail("reauth_not_fresh", u, fmt.Errorf("%w: identity provider did not perform a fresh login", ErrReauthRequired))
		}
	}
	acr := claimString(claims, "acr")
	amr := claimStrings(claims["amr"])
	actor := audit.Actor{Kind: audit.ActorUser, ID: u.ID, Name: u.Name, IP: ip.String(), Auth: core.AuthOIDC, ACR: acr}
	if provisioned {
		if _, err := o.s.emit(ctx, audit.Event{Type: audit.TUserChanged, Actor: actor, Subject: &audit.Subject{Kind: "user", ID: u.ID, Name: u.Name},
			Outcome: audit.OutcomeSuccess, Data: map[string]any{"action": "provisioned", "provider": providerID}}); err != nil {
			return nil, err
		}
	}
	if _, err := o.s.emit(ctx, audit.Event{Type: audit.TAuthSuccess, Actor: actor, Outcome: audit.OutcomeSuccess,
		Data: map[string]any{"channel": "web", "provider": providerID, "amr": amr, "groups": m.Groups, "roles": m.Roles, "reauth": st.reauth}}); err != nil {
		return nil, err
	}
	// sync profile, groups, roles
	now := o.s.now().UTC()
	u.LastSSOAt = &now
	if m.Email != "" {
		u.Email = m.Email
	}
	if m.DisplayName != "" {
		u.DisplayName = m.DisplayName
	}
	if err := o.s.st.UpdateUser(ctx, u); err != nil {
		return nil, err
	}
	if err := o.s.st.UpsertIdentity(ctx, u.ID, providerID, idt.Subject, storableClaims(claims)); err != nil {
		return nil, err
	}
	if err := o.s.st.SyncProviderGroups(ctx, u.ID, providerID, m.Groups); err != nil {
		return nil, err
	}
	if err := o.s.st.SyncIdPRoles(ctx, u.ID, providerID, o.staffConflictFree(ctx, u.ID, u.Name, providerID, m.Roles)); err != nil {
		return nil, err
	}
	sess, cookie, err := o.s.CreateSession(ctx, NewSessionParams{
		User: u, Method: core.AuthOIDC, ACR: acr, AMR: amr, Provider: providerID, OIDCSID: claimString(claims, "sid"),
		Refresh: tok.RefreshToken, IP: ip, UserAgent: ua, AuthTime: authTime, Flags: flags,
	})
	if err != nil {
		return nil, err
	}
	return &CallbackResult{Session: sess, Cookie: cookie, ReturnTo: st.returnTo, Reauth: st.reauth, OldSession: st.oldSession}, nil
}

// staffConflictFree returns roles without admin and auditor if granting them would give the user
// both staff roles (they are mutually exclusive): then neither is granted by the IdP, a
// high-severity event is emitted and admins and auditors are notified.
func (o *OIDC) staffConflictFree(ctx context.Context, userID, userName, provider string, roles []string) []string {
	mAdmin, mAud := slices.Contains(roles, core.RoleAdmin), slices.Contains(roles, core.RoleAuditor)
	if !mAdmin && !mAud {
		return roles
	}
	conflict := mAdmin && mAud
	if !conflict {
		cur, _ := o.s.st.UserRoles(ctx, userID)
		idp, _ := o.s.st.IdPRoles(ctx, userID, provider)
		other := slices.DeleteFunc(slices.Clone(cur), func(r string) bool { return slices.Contains(idp, r) })
		conflict = (mAdmin && slices.Contains(other, core.RoleAuditor)) || (mAud && slices.Contains(other, core.RoleAdmin))
	}
	if !conflict {
		return roles
	}
	_, _ = o.s.emit(ctx, audit.Event{Type: audit.TRoleChanged, Severity: audit.SevHigh, Actor: audit.Actor{Kind: audit.ActorSystem, Name: "oidc:" + provider},
		Subject: &audit.Subject{Kind: "user", ID: userID, Name: userName}, Outcome: audit.OutcomeDenied,
		Data: map[string]any{"reason": "admin_auditor_conflict", "provider": provider, "mapped_roles": roles}})
	o.s.notifyMsg(ctx, notify.Message{Event: audit.TRoleChanged, Severity: audit.SevHigh, To: []string{notify.ToAdmins, notify.ToAuditors},
		Title: "Conflicting staff roles from the identity provider", Users: []string{userName},
		Body: fmt.Sprintf("The role mapping of provider %s would make %s both admin and auditor; neither role was granted.", provider, userName)})
	return slices.DeleteFunc(slices.Clone(roles), func(r string) bool { return r == core.RoleAdmin || r == core.RoleAuditor })
}

func storableClaims(c map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range c {
		switch k {
		case "nonce", "at_hash", "c_hash":
			continue
		}
		out[k] = v
	}
	return out
}

// resolveUser finds or provisions the Ferret user for (provider, subject).
func (o *OIDC) resolveUser(ctx context.Context, pc *config.OIDCProvider, subject string, m *Mapping) (*core.User, bool, error) {
	u, err := o.s.st.GetUserByIdentity(ctx, pc.ID, subject)
	if err == nil {
		return u, false, nil
	}
	if !errors.Is(err, store.ErrNotFound) {
		return nil, false, err
	}
	if !m.Allowed {
		return nil, false, fmt.Errorf("%w: %s", ErrForbidden, m.DeniedReason)
	}
	source := core.SourceOIDCPrefix + pc.ID
	// A user pre-created by an admin for this provider is normally linked by its subject (stored at
	// pre-provisioning, found above). Without a stored subject it is linked only if the admin gave an
	// e-mail address and the IdP asserts exactly that address as verified – never by name alone
	// (whoever registers the name at the IdP first would get the account and its roles).
	if ex, err := o.s.st.GetUserByName(ctx, m.Username); err == nil {
		has, _ := o.s.st.HasIdentity(ctx, ex.ID, pc.ID)
		if ex.Source == source && !has && ex.Email != "" && m.EmailVerified && ex.Email == m.Email {
			return ex, false, nil
		}
		// never link to a local account or another provider's account by name (account takeover)
		return nil, false, fmt.Errorf("%w: user name %q is already taken", ErrConflict, m.Username)
	}
	if pc.AutoCreate != nil && !*pc.AutoCreate {
		return nil, false, fmt.Errorf("%w: user is not provisioned", ErrForbidden)
	}
	u = &core.User{Name: m.Username, Email: m.Email, DisplayName: m.DisplayName, Source: source, Status: core.UserActive}
	if err := o.s.st.CreateUser(ctx, u); err != nil {
		return nil, false, err
	}
	return u, true, nil
}

// Backchannel handles an OIDC Back-Channel Logout token.
func (o *OIDC) Backchannel(ctx context.Context, providerID, logoutToken string) error {
	p, err := o.provider(ctx, providerID)
	if err != nil {
		return err
	}
	t, err := p.logout.Verify(o.ctx(ctx), logoutToken)
	if err != nil {
		return fmt.Errorf("%w: invalid logout token", ErrBadRequest)
	}
	var c struct {
		SID    string         `json:"sid"`
		JTI    string         `json:"jti"`
		Nonce  *string        `json:"nonce"`
		Events map[string]any `json:"events"`
	}
	if err := t.Claims(&c); err != nil {
		return fmt.Errorf("%w: invalid logout token", ErrBadRequest)
	}
	if _, ok := c.Events[backchannelEvent]; !ok || c.Nonce != nil || (c.SID == "" && t.Subject == "") {
		return fmt.Errorf("%w: not a logout token", ErrBadRequest)
	}
	now := o.s.now()
	if t.IssuedAt.IsZero() || now.Sub(t.IssuedAt) > 10*time.Minute || t.IssuedAt.Sub(now) > 2*time.Minute {
		return fmt.Errorf("%w: stale logout token", ErrBadRequest)
	}
	if c.JTI != "" {
		o.mu.Lock()
		_, seen := o.jtis[providerID+"|"+c.JTI]
		o.jtis[providerID+"|"+c.JTI] = now
		o.mu.Unlock()
		if seen {
			return fmt.Errorf("%w: replayed logout token", ErrBadRequest)
		}
	}
	userID := ""
	if t.Subject != "" {
		userID, _ = o.s.st.UserIDByIdentity(ctx, providerID, t.Subject)
	}
	if c.SID == "" && userID == "" {
		return nil // unknown subject: nothing to do
	}
	if _, err := o.s.emit(ctx, audit.Event{Type: audit.TAuthLogout, Actor: audit.Actor{Kind: audit.ActorSystem, Name: "oidc:" + providerID},
		Subject: &audit.Subject{Kind: "user", ID: userID}, Outcome: audit.OutcomeSuccess,
		Data: map[string]any{"reason": "backchannel_logout", "provider": providerID, "by_sid": c.SID != ""}}); err != nil {
		return err
	}
	users, err := o.s.st.DeleteWebSessionsByOIDC(ctx, providerID, c.SID, userID)
	if err != nil {
		return err
	}
	// `ferret login` tokens must not outlive the IdP session they were obtained with
	if userID != "" {
		users = append(users, userID)
	}
	for _, u := range users {
		_, _ = o.s.st.DeleteUserCLITokens(ctx, u)
	}
	return nil
}

// RevalidateOnce refreshes tokens of OIDC sessions not revalidated for RefreshInterval. Sessions
// whose refresh is rejected by the IdP (or whose user is no longer allowed) are deleted.
func (o *OIDC) RevalidateOnce(ctx context.Context) error {
	list, err := o.s.st.RefreshableWebSessions(ctx, o.s.now().Add(-RefreshInterval), 100)
	if err != nil {
		return err
	}
	for _, ws := range list {
		o.revalidate(ctx, ws)
	}
	return nil
}

func (o *OIDC) revalidate(ctx context.Context, ws *store.WebSession) {
	p, err := o.provider(ctx, ws.Provider)
	if err != nil {
		return // provider unreachable: keep the session, try again later
	}
	rt, err := o.s.box.Open(refreshPurpose(ws.IDHash), ws.RefreshEnc)
	if err != nil {
		o.drop(ctx, ws, "refresh_token_unreadable")
		return
	}
	tok, err := p.oauth.TokenSource(o.ctx(ctx), &oauth2.Token{RefreshToken: string(rt), Expiry: time.Unix(1, 0)}).Token()
	if err != nil {
		var re *oauth2.RetrieveError
		if errors.As(err, &re) && re.Response != nil && re.Response.StatusCode >= 400 && re.Response.StatusCode < 500 {
			o.drop(ctx, ws, "idp_revalidation_failed")
		}
		return
	}
	subject, _ := o.s.st.IdentitySubject(ctx, ws.UserID, ws.Provider)
	claims := map[string]any{}
	if raw, _ := tok.Extra("id_token").(string); raw != "" {
		idt, err := p.verifier.Verify(o.ctx(ctx), raw)
		if err != nil || idt.Claims(&claims) != nil || idt.Subject != subject {
			o.drop(ctx, ws, "idp_revalidation_failed")
			return
		}
	} else {
		// no ID token in the refresh response: allowed_groups and the group/role mapping are
		// re-checked against the userinfo endpoint; if that is not possible, revalidation failed
		ui, err := p.op.UserInfo(o.ctx(ctx), oauth2.StaticTokenSource(tok))
		if err != nil || ui.Claims(&claims) != nil || ui.Subject != subject || subject == "" {
			o.drop(ctx, ws, "idp_revalidation_failed")
			return
		}
	}
	m := MapClaims(&p.cfg, claims)
	if !groupsAllowed(&p.cfg, m.IdPGroups) {
		o.drop(ctx, ws, "no_longer_allowed")
		return
	}
	var id core.Identity
	_ = json.Unmarshal([]byte(ws.Identity), &id)
	_ = o.s.st.SyncProviderGroups(ctx, ws.UserID, ws.Provider, m.Groups)
	_ = o.s.st.SyncIdPRoles(ctx, ws.UserID, ws.Provider, o.staffConflictFree(ctx, ws.UserID, id.UserName, ws.Provider, m.Roles))
	next := string(rt)
	if tok.RefreshToken != "" {
		next = tok.RefreshToken
	}
	enc, err := o.s.box.Seal(refreshPurpose(ws.IDHash), []byte(next))
	if err != nil {
		return
	}
	_ = o.s.st.UpdateWebSessionRefresh(ctx, ws.IDHash, enc, o.s.now())
}

func (o *OIDC) drop(ctx context.Context, ws *store.WebSession, reason string) {
	var id core.Identity
	_ = json.Unmarshal([]byte(ws.Identity), &id)
	if _, err := o.s.emit(ctx, audit.Event{Type: audit.TAuthLogout, Actor: audit.Actor{Kind: audit.ActorSystem, Name: "oidc:" + ws.Provider},
		Subject: &audit.Subject{Kind: "user", ID: ws.UserID, Name: id.UserName}, Outcome: audit.OutcomeSuccess,
		Data: map[string]any{"reason": reason, "provider": ws.Provider}}); err != nil {
		return
	}
	_ = o.s.st.DeleteWebSession(ctx, ws.IDHash)
	_, _ = o.s.st.DeleteUserCLITokens(ctx, ws.UserID)
}

// Run revalidates OIDC sessions every minute and prunes expired sessions until ctx is done.
func (s *Service) Run(ctx context.Context) error {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
			if err := s.OIDC.RevalidateOnce(ctx); err != nil {
				s.log.Warn("oidc revalidation", "err", err)
			}
			if _, err := s.PruneSessions(ctx); err != nil {
				s.log.Warn("prune web sessions", "err", err)
			}
		}
	}
}
