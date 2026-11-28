package auth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/devpatf/ferret/internal/audit"
	"github.com/devpatf/ferret/internal/config"
	"github.com/devpatf/ferret/internal/core"
	"github.com/devpatf/ferret/internal/ids"
	"github.com/devpatf/ferret/internal/store"
)

// WebAuthn ceremony kinds (a flow can only be finished by the matching endpoint).
const (
	flowMFA      = "mfa"      // second factor after password
	flowSession  = "session"  // re-auth / approvals for the logged-in user
	flowPasskey  = "passkey"  // usernameless login
	flowRegister = "register" // add a credential
	flowSetup    = "setup"    // first admin registration
)

type waFlow struct {
	kind    string
	userID  string // "" for usernameless login
	data    webauthn.SessionData
	expires time.Time
}

// FlowOptions is sent to the browser: the WebAuthn options plus our flow id.
type FlowOptions struct {
	PublicKey any    `json:"public_key"`
	FlowID    string `json:"flow_id"`
}

// Assertion is the browser's answer: {flow_id, credential}.
type Assertion struct {
	FlowID     string          `json:"flow_id"`
	Credential json.RawMessage `json:"credential"`
}

func newWebAuthn(cfg *config.Config) (*webauthn.WebAuthn, error) {
	u, err := url.Parse(cfg.PublicURL)
	if err != nil || u.Hostname() == "" {
		return nil, fmt.Errorf("auth: invalid public_url for WebAuthn")
	}
	if net.ParseIP(u.Hostname()) != nil {
		// WebAuthn requires a domain as relying party id; passkeys are unavailable on IP URLs.
		return nil, nil
	}
	origin := u.Scheme + "://" + u.Host
	return webauthn.New(&webauthn.Config{
		RPID:          u.Hostname(),
		RPDisplayName: "Ferret",
		RPOrigins:     []string{origin},
		Timeouts: webauthn.TimeoutsConfig{
			Login:        webauthn.TimeoutConfig{Enforce: true, Timeout: FlowTTL, TimeoutUVD: FlowTTL},
			Registration: webauthn.TimeoutConfig{Enforce: true, Timeout: FlowTTL, TimeoutUVD: FlowTTL},
		},
	})
}

// waUser adapts a Ferret user and its WebAuthn factors to webauthn.User.
type waUser struct {
	id      []byte
	name    string
	display string
	creds   []webauthn.Credential
	factors map[string]*store.MFAFactor // by string(credential id)
}

func (u *waUser) WebAuthnID() []byte                         { return u.id }
func (u *waUser) WebAuthnName() string                       { return u.name }
func (u *waUser) WebAuthnDisplayName() string                { return u.display }
func (u *waUser) WebAuthnCredentials() []webauthn.Credential { return u.creds }

func (s *Service) loadWAUser(ctx context.Context, u *core.User) (*waUser, error) {
	w := &waUser{id: []byte(u.ID), name: u.Name, display: u.DisplayName, factors: map[string]*store.MFAFactor{}}
	if w.display == "" {
		w.display = u.Name
	}
	fs, err := s.st.ListMFAFactors(ctx, u.ID)
	if err != nil {
		return nil, err
	}
	for _, f := range fs {
		if f.Kind != store.MFAWebAuthn {
			continue
		}
		pt, err := s.box.Open(mfaPurpose(f.ID), f.DataEnc)
		if err != nil {
			continue
		}
		var c webauthn.Credential
		if json.Unmarshal(pt, &c) != nil {
			continue
		}
		w.creds = append(w.creds, c)
		w.factors[string(c.ID)] = f
	}
	return w, nil
}

func (s *Service) putFlow(kind, userID string, data *webauthn.SessionData) string {
	id := ids.HexToken(16)
	s.mu.Lock()
	s.gcLocked()
	s.flows[id] = &waFlow{kind: kind, userID: userID, data: *data, expires: s.now().Add(FlowTTL)}
	s.mu.Unlock()
	return id
}

// takeFlow removes and returns a flow (single use).
func (s *Service) takeFlow(id, kind string) (*waFlow, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, ok := s.flows[id]
	if !ok || f.kind != kind || s.now().After(f.expires) {
		return nil, false
	}
	delete(s.flows, id)
	return f, true
}

func (s *Service) beginUserAssertion(ctx context.Context, u *core.User, kind string) (*FlowOptions, error) {
	if s.wa == nil {
		return nil, ErrPasskeysUnavailable
	}
	w, err := s.loadWAUser(ctx, u)
	if err != nil {
		return nil, err
	}
	if len(w.creds) == 0 {
		return nil, fmt.Errorf("%w: no security key registered", ErrBadRequest)
	}
	opts, data, err := s.wa.BeginLogin(w, webauthn.WithUserVerification(protocol.VerificationPreferred))
	if err != nil {
		return nil, err
	}
	return &FlowOptions{PublicKey: opts.Response, FlowID: s.putFlow(kind, u.ID, data)}, nil
}

// BeginSessionAssertion starts a WebAuthn assertion for the logged-in user (re-auth, approvals).
func (s *Service) BeginSessionAssertion(ctx context.Context, u *core.User) (*FlowOptions, error) {
	return s.beginUserAssertion(ctx, u, flowSession)
}

// VerifySessionAssertion checks an assertion begun with BeginSessionAssertion for u.
func (s *Service) VerifySessionAssertion(ctx context.Context, u *core.User, a *Assertion) error {
	_, err := s.finishUserAssertion(ctx, u, flowSession, a)
	return err
}

func (s *Service) finishUserAssertion(ctx context.Context, u *core.User, kind string, a *Assertion) (*store.MFAFactor, error) {
	if s.wa == nil {
		return nil, ErrPasskeysUnavailable
	}
	if a == nil {
		return nil, ErrInvalidCredentials
	}
	f, ok := s.takeFlow(a.FlowID, kind)
	if !ok || f.userID != u.ID {
		return nil, ErrInvalidCredentials
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(a.Credential)
	if err != nil {
		return nil, ErrInvalidCredentials
	}
	w, err := s.loadWAUser(ctx, u)
	if err != nil {
		return nil, err
	}
	cred, err := s.wa.ValidateLogin(w, f.data, parsed)
	if err != nil {
		return nil, ErrInvalidCredentials
	}
	return s.updateCredential(ctx, w, cred)
}

func (s *Service) updateCredential(ctx context.Context, w *waUser, cred *webauthn.Credential) (*store.MFAFactor, error) {
	if cred.Authenticator.CloneWarning {
		return nil, fmt.Errorf("%w: authenticator signature counter went backwards (possible clone)", ErrInvalidCredentials)
	}
	f, ok := w.factors[string(cred.ID)]
	if !ok {
		return nil, ErrInvalidCredentials
	}
	b, _ := json.Marshal(cred)
	enc, err := s.box.Seal(mfaPurpose(f.ID), b)
	if err != nil {
		return nil, err
	}
	if err := s.st.UpdateMFAFactorData(ctx, f.ID, enc, s.now()); err != nil {
		return nil, err
	}
	return f, nil
}

// BeginPasskeyLogin starts a usernameless (discoverable credential) login.
func (s *Service) BeginPasskeyLogin(ip netip.Addr) (*FlowOptions, error) {
	if s.wa == nil {
		return nil, ErrPasskeysUnavailable
	}
	if !s.AllowIP(ip) {
		return nil, ErrRateLimited
	}
	opts, data, err := s.wa.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return nil, err
	}
	return &FlowOptions{PublicKey: opts.Response, FlowID: s.putFlow(flowPasskey, "", data)}, nil
}

// FinishPasskeyLogin completes a usernameless login.
func (s *Service) FinishPasskeyLogin(ctx context.Context, a *Assertion, ip netip.Addr, ua string) (*LoginResult, error) {
	if s.wa == nil {
		return nil, ErrPasskeysUnavailable
	}
	if !s.AllowIP(ip) {
		return nil, ErrRateLimited
	}
	f, ok := s.takeFlow(a.FlowID, flowPasskey)
	if !ok {
		return nil, ErrInvalidCredentials
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(a.Credential)
	if err != nil {
		return nil, ErrInvalidCredentials
	}
	var user *core.User
	var wu *waUser
	handler := func(rawID, userHandle []byte) (webauthn.User, error) {
		u, err := s.st.GetUser(ctx, string(userHandle))
		if err != nil {
			return nil, err
		}
		w, err := s.loadWAUser(ctx, u)
		if err != nil {
			return nil, err
		}
		user, wu = u, w
		return w, nil
	}
	cred, err := s.wa.ValidateDiscoverableLogin(handler, f.data, parsed)
	fail := func(reason string) (*LoginResult, error) {
		a := audit.Actor{Kind: audit.ActorAnonymous, IP: ip.String(), Auth: core.AuthPasskey}
		if user != nil {
			a = audit.Actor{Kind: audit.ActorUser, ID: user.ID, Name: user.Name, IP: ip.String(), Auth: core.AuthPasskey}
		}
		_, _ = s.emit(ctx, audit.Event{Type: audit.TAuthFailure, Severity: audit.SevNotice, Actor: a, Outcome: audit.OutcomeFailure, Data: map[string]any{"reason": reason, "channel": "web"}})
		return nil, ErrInvalidCredentials
	}
	if err != nil || user == nil {
		return fail("bad_assertion")
	}
	if !user.Active() {
		return fail("disabled")
	}
	// Passkeys of SSO accounts are only usable inside an existing SSO session (approvals, step-up):
	// a passkey login would bypass the IdP (allowed_groups, back-channel logout, IdP MFA).
	if user.Source != core.SourceLocal {
		return fail("not_local")
	}
	// no password lockout here: a passkey assertion cannot be brute-forced, and failed password
	// attempts by others must not keep the owner out
	ssoOnly := s.BoolSetting(ctx, "security.sso_only", false)
	if ssoOnly && !user.BreakGlass {
		return fail("sso_only")
	}
	if _, err := s.updateCredential(ctx, wu, cred); err != nil {
		return fail("clone_warning")
	}
	sess, cookie, err := s.finishLocal(ctx, user, core.AuthPasskey, "mfa", []string{"hwk", "user"}, ip, ua, nil, ssoOnly)
	if err != nil {
		return nil, err
	}
	return &LoginResult{Session: sess, Cookie: cookie}, nil
}

// BeginRegistration starts adding a passkey / security key for u.
func (s *Service) BeginRegistration(ctx context.Context, u *core.User) (*FlowOptions, error) {
	if s.wa == nil {
		return nil, ErrPasskeysUnavailable
	}
	w, err := s.loadWAUser(ctx, u)
	if err != nil {
		return nil, err
	}
	return s.beginRegistration(w, flowRegister, u.ID)
}

func (s *Service) beginRegistration(w *waUser, kind, userID string) (*FlowOptions, error) {
	if s.wa == nil {
		return nil, ErrPasskeysUnavailable
	}
	var excl []protocol.CredentialDescriptor
	for _, c := range w.creds {
		excl = append(excl, c.Descriptor())
	}
	opts, data, err := s.wa.BeginRegistration(w,
		webauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirementPreferred),
		webauthn.WithExclusions(excl),
		webauthn.WithConveyancePreference(protocol.PreferNoAttestation),
	)
	if err != nil {
		return nil, err
	}
	return &FlowOptions{PublicKey: opts.Response, FlowID: s.putFlow(kind, userID, data)}, nil
}

// FinishRegistration verifies the attestation and stores the credential.
func (s *Service) FinishRegistration(ctx context.Context, actor *core.Identity, u *core.User, a *Assertion, name string) (*store.MFAFactor, error) {
	f, ok := s.takeFlow(a.FlowID, flowRegister)
	if !ok || f.userID != u.ID {
		return nil, ErrNotFound
	}
	w, err := s.loadWAUser(ctx, u)
	if err != nil {
		return nil, err
	}
	cred, err := s.createCredential(w, f, a)
	if err != nil {
		return nil, err
	}
	if name == "" {
		name = "Passkey"
	}
	b, _ := json.Marshal(cred)
	return s.addFactor(ctx, actor, u, store.MFAWebAuthn, name, b)
}

func (s *Service) createCredential(w *waUser, f *waFlow, a *Assertion) (*webauthn.Credential, error) {
	if s.wa == nil {
		return nil, ErrPasskeysUnavailable
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(a.Credential)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid credential", ErrBadRequest)
	}
	if !bytes.Equal(f.data.UserID, w.id) {
		return nil, ErrInvalidCredentials
	}
	cred, err := s.wa.CreateCredential(w, f.data, parsed)
	if err != nil {
		var pe *protocol.Error
		if errors.As(err, &pe) {
			return nil, fmt.Errorf("%w: %s", ErrBadRequest, pe.Details)
		}
		return nil, fmt.Errorf("%w: credential rejected", ErrBadRequest)
	}
	return cred, nil
}

// ErrPasskeysUnavailable is returned when public_url has no domain (WebAuthn needs one).
var ErrPasskeysUnavailable = errors.New("passkeys are unavailable: public_url must use a domain name, not an IP address")

// PasskeysAvailable reports whether WebAuthn is configured.
func (s *Service) PasskeysAvailable() bool { return s.wa != nil }
