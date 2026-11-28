package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"reflect"
	"regexp"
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
	"github.com/devpatf/ferret/internal/notify"
	"github.com/devpatf/ferret/internal/policy"
	"github.com/devpatf/ferret/internal/store"
)

// readBody reads a limited JSON body for overlay decoding.
func readBody(r *http.Request) ([]byte, error) {
	if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		return nil, badRequest("content type must be application/json")
	}
	b, err := io.ReadAll(io.LimitReader(r.Body, MaxBody))
	if err != nil || len(b) == 0 {
		return nil, badRequest("request body required")
	}
	return b, nil
}

// managedBy applies the managed_by=file rule (contracts §5): file-managed objects can only be
// changed by bearer tokens that send managed_by "file"; only tokens may set it.
func managedBy(r *http.Request, current, requested string) (string, error) {
	viaToken := pr(r).token != nil
	if current == core.ManagedByFile && (!viaToken || requested != core.ManagedByFile) {
		return "", fmt.Errorf("%w: managed by file (ferret apply); read-only here", store.ErrConflict)
	}
	if requested == core.ManagedByFile {
		if !viaToken {
			return "", badRequest("managed_by=file can only be set by ferret apply")
		}
		return core.ManagedByFile, nil
	}
	if requested != "" && requested != core.ManagedByUI {
		return "", badRequest("managed_by must be ui or file")
	}
	return core.ManagedByUI, nil
}

func conflictMsg(err error) error {
	if errors.Is(err, store.ErrConflict) && strings.Contains(err.Error(), "managed by file") {
		return fmt.Errorf("%w: object is managed by file (ferret apply)", auth.ErrConflict)
	}
	return err
}

// ---------- targets ----------

var targetNameRe = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$`)

// TargetView is the API representation of a target.
type TargetView struct {
	*core.Target
	SecretSet bool `json:"secret_set"`
}

type targetInput struct {
	core.Target
	Secret *string `json:"secret"`
}

func targetAudit(t *core.Target) map[string]any {
	m, _ := toJSONValue(t).(map[string]any)
	if m == nil {
		return nil
	}
	if len(t.SecretEnc) > 0 {
		m["secret"] = RedactedMarker(t.SecretEnc)
	}
	return m
}

func (s *Server) validateTarget(t *core.Target) error {
	if len(t.Name) > 253 || !targetNameRe.MatchString(t.Name) {
		return badRequest("name must be DNS-like (letters, digits, '-' and '.')")
	}
	if strings.HasSuffix(strings.ToLower(t.Name), strings.ToLower(s.cfg.JumpSuffix)) {
		return badRequest("name must not end with the jump suffix %s", s.cfg.JumpSuffix)
	}
	a := strings.TrimSpace(t.Address)
	if a == "" || len(a) > 253 || strings.ContainsAny(a, " /@\t\r\n") {
		return badRequest("address must be a host name or IP address")
	}
	if t.Port < 1 || t.Port > 65535 {
		return badRequest("port must be 1..65535")
	}
	switch t.Auth {
	case core.TargetAuthCA, core.TargetAuthKey, core.TargetAuthPassword:
	default:
		return badRequest("auth must be ferret-ca, key or password")
	}
	if (t.Auth == core.TargetAuthKey || t.Auth == core.TargetAuthPassword) && len(t.SecretEnc) == 0 {
		return badRequest("auth %s needs a secret", t.Auth)
	}
	if t.HostCA != "" {
		if _, _, _, _, err := ssh.ParseAuthorizedKey([]byte(t.HostCA)); err != nil {
			return badRequest("host_ca must be an authorized_keys formatted public key")
		}
	}
	for _, p := range t.HostKeyPins {
		if !strings.HasPrefix(p, "SHA256:") || len(p) < 20 {
			return badRequest("host_key_pins must be SHA256 fingerprints")
		}
	}
	for k, v := range t.Tags {
		if k == "" || len(k) > 64 || len(v) > 128 {
			return badRequest("invalid tag %q", k)
		}
	}
	return nil
}

func (s *Server) sealTargetSecret(t *core.Target, secret *string) error {
	if secret == nil {
		return nil
	}
	if *secret == "" {
		t.SecretEnc = nil
		return nil
	}
	if t.Auth == core.TargetAuthKey {
		if _, err := ssh.ParseRawPrivateKey([]byte(*secret)); err != nil {
			return badRequest("secret must be an unencrypted private key (PEM/OpenSSH)")
		}
	}
	enc, err := s.o.Box.Seal("target-secret:"+t.ID, []byte(*secret))
	if err != nil {
		return err
	}
	t.SecretEnc = enc
	return nil
}

func (s *Server) listTargets(w http.ResponseWriter, r *http.Request) {
	ts, err := s.st.ListTargets(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := make([]TargetView, 0, len(ts))
	for _, t := range ts {
		out = append(out, TargetView{t, len(t.SecretEnc) > 0})
	}
	writeJSON(w, http.StatusOK, paginate(r, out))
}

func (s *Server) loadTarget(r *http.Request) (*core.Target, error) {
	t, err := s.st.GetTarget(r.Context(), chi.URLParam(r, "id"))
	if errors.Is(err, store.ErrNotFound) {
		t, err = s.st.GetTargetByName(r.Context(), chi.URLParam(r, "id"))
	}
	return t, err
}

func (s *Server) getTarget(w http.ResponseWriter, r *http.Request) {
	t, err := s.loadTarget(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, TargetView{t, len(t.SecretEnc) > 0})
}

func (s *Server) createTarget(w http.ResponseWriter, r *http.Request) {
	var in targetInput
	in.Port, in.Auth, in.Enabled = 22, core.TargetAuthCA, true
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	t := in.Target
	t.ID = ids.New(ids.Target)
	mb, err := managedBy(r, "", in.ManagedBy)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	t.ManagedBy = mb
	if pr(r).token == nil {
		t.HostKeyPins = nil // pins are added through /test + /pin
	}
	if err := s.sealTargetSecret(&t, in.Secret); err != nil {
		s.fail(w, r, err)
		return
	}
	if err := s.validateTarget(&t); err != nil {
		s.fail(w, r, err)
		return
	}
	if err := s.emit(r, audit.Event{Type: audit.TTargetChanged, Subject: &audit.Subject{Kind: "target", ID: t.ID, Name: t.Name},
		Data: map[string]any{"action": "create", "diff": Diff(nil, targetAudit(&t))}}); err != nil {
		s.fail(w, r, err)
		return
	}
	if err := s.st.CreateTarget(r.Context(), &t); err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, TargetView{&t, len(t.SecretEnc) > 0})
}

func (s *Server) updateTarget(w http.ResponseWriter, r *http.Request) {
	old, err := s.loadTarget(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	body, err := readBody(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(body, &raw); err != nil {
		s.fail(w, r, badRequest("invalid JSON"))
		return
	}
	in := targetInput{Target: *old}
	in.ManagedBy, in.Tags, in.HostKeyPins = "", nil, nil
	if err := json.Unmarshal(body, &in); err != nil {
		s.fail(w, r, badRequest("invalid JSON"))
		return
	}
	if _, ok := raw["tags"]; !ok {
		in.Tags = old.Tags
	}
	if _, ok := raw["host_key_pins"]; !ok {
		in.HostKeyPins = old.HostKeyPins
	}
	t := in.Target
	t.ID, t.CreatedAt, t.SecretEnc = old.ID, old.CreatedAt, old.SecretEnc
	if t.ManagedBy, err = managedBy(r, old.ManagedBy, in.ManagedBy); err != nil {
		s.fail(w, r, conflictMsg(err))
		return
	}
	if pr(r).token == nil {
		for _, p := range t.HostKeyPins {
			if !slices.Contains(old.HostKeyPins, p) {
				s.fail(w, r, badRequest("new host key pins must be confirmed through /test and /pin"))
				return
			}
		}
	}
	if err := s.sealTargetSecret(&t, in.Secret); err != nil {
		s.fail(w, r, err)
		return
	}
	if err := s.validateTarget(&t); err != nil {
		s.fail(w, r, err)
		return
	}
	if err := s.emit(r, audit.Event{Type: audit.TTargetChanged, Subject: &audit.Subject{Kind: "target", ID: t.ID, Name: t.Name},
		Data: map[string]any{"action": "update", "diff": Diff(targetAudit(old), targetAudit(&t))}}); err != nil {
		s.fail(w, r, err)
		return
	}
	if err := s.st.UpdateTarget(r.Context(), &t); err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, TargetView{&t, len(t.SecretEnc) > 0})
}

func (s *Server) deleteTarget(w http.ResponseWriter, r *http.Request) {
	t, err := s.loadTarget(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if _, err := managedBy(r, t.ManagedBy, r.URL.Query().Get("managed_by")); err != nil {
		s.fail(w, r, conflictMsg(err))
		return
	}
	if err := s.emit(r, audit.Event{Type: audit.TTargetChanged, Severity: audit.SevNotice, Subject: &audit.Subject{Kind: "target", ID: t.ID, Name: t.Name},
		Data: map[string]any{"action": "delete", "diff": Diff(targetAudit(t), nil)}}); err != nil {
		s.fail(w, r, err)
		return
	}
	if err := s.st.DeleteTarget(r.Context(), t.ID); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) testTarget(w http.ResponseWriter, r *http.Request) {
	if s.o.Tester == nil {
		writeErr(w, http.StatusServiceUnavailable, CodeInternal, "connection tests unavailable")
		return
	}
	t, err := s.loadTarget(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	res, err := s.o.Tester.TestTarget(r.Context(), t)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if res.Fingerprint != "" {
		s.mu.Lock()
		s.lastTests[t.ID] = lastTest{fingerprint: res.Fingerprint, at: s.now()}
		s.mu.Unlock()
	}
	writeJSON(w, http.StatusOK, res)
}

// PinWindow is how long a connection test result can be pinned.
const PinWindow = 10 * time.Minute

func (s *Server) pinTarget(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Fingerprint string `json:"fingerprint"`
	}
	if err := decode(r, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	t, err := s.loadTarget(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if _, err := managedBy(r, t.ManagedBy, t.ManagedBy); err != nil && pr(r).token == nil {
		s.fail(w, r, conflictMsg(err))
		return
	}
	s.mu.Lock()
	lt, ok := s.lastTests[t.ID]
	s.mu.Unlock()
	if !ok || lt.fingerprint != req.Fingerprint || s.now().Sub(lt.at) > PinWindow {
		s.fail(w, r, badRequest("fingerprint must equal the result of a connection test from the last %s", PinWindow))
		return
	}
	if slices.Contains(t.HostKeyPins, req.Fingerprint) {
		writeJSON(w, http.StatusOK, TargetView{t, len(t.SecretEnc) > 0})
		return
	}
	if err := s.emit(r, audit.Event{Type: audit.THostKeyPinned, Severity: audit.SevNotice, Subject: &audit.Subject{Kind: "target", ID: t.ID, Name: t.Name},
		Data: map[string]any{"fingerprint": req.Fingerprint, "previous": t.HostKeyPins}}); err != nil {
		s.fail(w, r, err)
		return
	}
	t.HostKeyPins = append(t.HostKeyPins, req.Fingerprint)
	if err := s.st.UpdateTarget(r.Context(), t); err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, TargetView{t, len(t.SecretEnc) > 0})
}

// ---------- users ----------

// UserView adds roles and groups.
type UserView struct {
	*core.User
	Roles  []string `json:"roles"`
	Groups []string `json:"groups"`
}

func (s *Server) userView(r *http.Request, u *core.User) UserView {
	roles, _ := s.st.UserRoles(r.Context(), u.ID)
	groups, _ := s.st.UserGroupNames(r.Context(), u.ID)
	return UserView{u, nonNil(roles), nonNil(groups)}
}

func (s *Server) listUsers(w http.ResponseWriter, r *http.Request) {
	us, err := s.st.ListUsers(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := make([]UserView, 0, len(us))
	for _, u := range us {
		out = append(out, s.userView(r, u))
	}
	writeJSON(w, http.StatusOK, paginate(r, out))
}

func (s *Server) loadUser(r *http.Request) (*core.User, error) {
	u, err := s.st.GetUser(r.Context(), chi.URLParam(r, "id"))
	if errors.Is(err, store.ErrNotFound) {
		u, err = s.st.GetUserByName(r.Context(), chi.URLParam(r, "id"))
	}
	return u, err
}

func (s *Server) getUser(w http.ResponseWriter, r *http.Request) {
	u, err := s.loadUser(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, s.userView(r, u))
}

var userNameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)

type userInput struct {
	Name        *string `json:"name"`
	Email       *string `json:"email"`
	DisplayName *string `json:"display_name"`
	Password    *string `json:"password"`
	BreakGlass  *bool   `json:"break_glass"`
	Source      string  `json:"source"` // "local" (default) or "oidc:<provider>" (pre-provisioning)
	// Subject is the IdP subject ("sub") of a pre-provisioned SSO user; the first SSO login with
	// that subject is linked to the account.
	Subject string `json:"subject"`
}

func (s *Server) applyUserInput(r *http.Request, u *core.User, in *userInput, creating bool) error {
	if in.Name != nil {
		if !creating && u.Source != core.SourceLocal && *in.Name != u.Name {
			return badRequest("SSO users are named by their identity provider")
		}
		if !userNameRe.MatchString(*in.Name) {
			return badRequest("invalid user name")
		}
		u.Name = *in.Name
	}
	if in.Email != nil {
		if len(*in.Email) > 254 || (*in.Email != "" && !strings.Contains(*in.Email, "@")) {
			return badRequest("invalid email")
		}
		u.Email = *in.Email
	}
	if in.DisplayName != nil {
		u.DisplayName = truncate(*in.DisplayName, 128)
	}
	if in.Password != nil {
		if u.Source != core.SourceLocal {
			return badRequest("SSO users have no password")
		}
		if err := auth.CheckPasswordPolicy(*in.Password); err != nil {
			return badRequest("%v", err)
		}
		h, err := auth.HashPassword(*in.Password)
		if err != nil {
			return err
		}
		u.PasswordHash = h
	}
	if in.BreakGlass != nil && *in.BreakGlass != u.BreakGlass {
		if *in.BreakGlass {
			if u.Source != core.SourceLocal {
				return badRequest("break-glass accounts must be local")
			}
			n, err := s.st.CountBreakGlass(r.Context())
			if err != nil {
				return err
			}
			if n >= auth.MaxBreakGlass {
				return fmt.Errorf("%w: at most %d break-glass accounts are allowed", auth.ErrConflict, auth.MaxBreakGlass)
			}
		}
		u.BreakGlass = *in.BreakGlass
	}
	if u.Name == "" {
		return badRequest("name is required")
	}
	return nil
}

func userAudit(u *core.User) map[string]any {
	m, _ := toJSONValue(u).(map[string]any)
	if m != nil && u.PasswordHash != "" {
		m["password"] = RedactedMarker(u.PasswordHash)
	}
	return m
}

func (s *Server) createUser(w http.ResponseWriter, r *http.Request) {
	var in userInput
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	u := &core.User{ID: ids.New(ids.User), Status: core.UserActive, Source: core.SourceLocal, CreatedAt: s.now().UTC()}
	if in.Source != "" && in.Source != core.SourceLocal {
		p := strings.TrimPrefix(in.Source, core.SourceOIDCPrefix)
		if !strings.HasPrefix(in.Source, core.SourceOIDCPrefix) || s.o.Auth.OIDC.ProviderConfig(p) == nil {
			s.fail(w, r, badRequest("source must be local or oidc:<provider>"))
			return
		}
		u.Source = in.Source
	}
	if in.Subject != "" {
		if u.Source == core.SourceLocal || len(in.Subject) > 255 {
			s.fail(w, r, badRequest("subject is only valid for SSO users (max 255 characters)"))
			return
		}
		if _, err := s.st.UserIDByIdentity(r.Context(), strings.TrimPrefix(u.Source, core.SourceOIDCPrefix), in.Subject); err == nil {
			s.fail(w, r, fmt.Errorf("%w: this subject is already linked to a user", auth.ErrConflict))
			return
		}
	}
	if err := s.applyUserInput(r, u, &in, true); err != nil {
		s.fail(w, r, err)
		return
	}
	data := map[string]any{"action": "create", "diff": Diff(nil, userAudit(u))}
	if in.Subject != "" {
		data["subject"] = in.Subject
	}
	if err := s.emit(r, audit.Event{Type: audit.TUserChanged, Severity: audit.SevNotice, Subject: userSubject(u), Data: data}); err != nil {
		s.fail(w, r, err)
		return
	}
	if err := s.st.CreateUser(r.Context(), u); err != nil {
		s.fail(w, r, err)
		return
	}
	_ = s.st.SetUserCreatedBy(r.Context(), u.ID, pr(r).id.UserID)
	if in.Subject != "" {
		if err := s.st.UpsertIdentity(r.Context(), u.ID, strings.TrimPrefix(u.Source, core.SourceOIDCPrefix), in.Subject, map[string]any{"sub": in.Subject}); err != nil {
			s.fail(w, r, err)
			return
		}
	}
	_ = s.st.BindRole(r.Context(), core.RoleUser, "user", u.ID)
	if u.BreakGlass {
		s.notifyAuditors(r, audit.TUserChanged, "Break-glass account created", fmt.Sprintf("%s created the break-glass account %s.", pr(r).id.UserName, u.Name))
	}
	writeJSON(w, http.StatusCreated, s.userView(r, u))
}

func (s *Server) updateUser(w http.ResponseWriter, r *http.Request) {
	old, err := s.loadUser(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var in userInput
	if err := decode(r, &in); err != nil {
		s.fail(w, r, err)
		return
	}
	u := *old
	if err := s.applyUserInput(r, &u, &in, false); err != nil {
		s.fail(w, r, err)
		return
	}
	pwChanged := u.PasswordHash != old.PasswordHash
	staffPW := false
	var proposal *store.Proposal
	if pwChanged {
		self := u.ID == pr(r).id.UserID
		roles, _ := s.st.UserRoles(r.Context(), u.ID)
		admin, auditor := staffRoles(roles)
		switch {
		case self:
			// changing one's own password needs a fresh authentication (a stolen cookie must not
			// be able to take the account over)
			if p := pr(r); p.sess == nil || !s.o.Auth.FreshAuth(p.sess, config.ReauthWindow) {
				s.fail(w, r, fmt.Errorf("%w: re-authenticate to change your password", auth.ErrReauthRequired))
				return
			}
		case admin || auditor:
			// resetting the password of another staff account is a privileged change (H2)
			staffPW = true
			proposal, err = s.gatePrivileged(r, propUserPassword+u.ID, "password of user "+u.Name,
				map[string]any{"before": RedactedMarker(old.PasswordHash), "after": RedactedMarker(u.PasswordHash)},
				privValue{PasswordHash: u.PasswordHash, Affected: []string{u.ID}}, r.URL.Query().Get("reason"))
			if err != nil {
				s.fail(w, r, err)
				return
			}
			if proposal != nil {
				u.PasswordHash, pwChanged = old.PasswordHash, false // applied on approval
			}
		}
	}
	sev := audit.SevInfo
	if u.BreakGlass != old.BreakGlass || pwChanged {
		sev = audit.SevNotice
	}
	if staffPW && pwChanged {
		sev = audit.SevHigh
	}
	if !reflect.DeepEqual(&u, old) {
		if err := s.emit(r, audit.Event{Type: audit.TUserChanged, Severity: sev, Subject: userSubject(&u),
			Data: map[string]any{"action": "update", "diff": Diff(userAudit(old), userAudit(&u))}}); err != nil {
			s.fail(w, r, err)
			return
		}
		if err := s.st.UpdateUser(r.Context(), &u); err != nil {
			s.fail(w, r, err)
			return
		}
	}
	if pwChanged {
		s.afterPasswordChange(r, &u)
	}
	if staffPW && pwChanged {
		s.notifyStaffPassword(r, &u, nil)
	}
	if u.BreakGlass && !old.BreakGlass {
		s.notifyAuditors(r, audit.TUserChanged, "Break-glass account flagged", fmt.Sprintf("%s made %s a break-glass account.", pr(r).id.UserName, u.Name))
	}
	if proposal != nil {
		writeProposal(w, proposal, map[string]any{"user": s.userView(r, &u)})
		return
	}
	writeJSON(w, http.StatusOK, s.userView(r, &u))
}

// lastAdmin reports whether removing admin rights from u would leave no active admin.
func (s *Server) lastAdmin(r *http.Request, u *core.User) bool {
	roles, _ := s.st.UserRoles(r.Context(), u.ID)
	if !slices.Contains(roles, core.RoleAdmin) || !u.Active() {
		return false
	}
	n, err := s.st.CountUsersWithRole(r.Context(), core.RoleAdmin)
	return err != nil || n <= 1
}

// cutOff revokes certificates, kills live sessions and web sessions of a user.
func (s *Server) cutOff(r *http.Request, u *core.User, reason string) {
	ctx := r.Context()
	if s.o.CA != nil {
		if serials, err := s.o.CA.RevokeUser(ctx, u.ID); err == nil && len(serials) > 0 {
			_ = s.emit(r, audit.Event{Type: audit.TCertRevoked, Severity: audit.SevNotice, Subject: userSubject(u), Data: map[string]any{"serials": serials, "reason": reason}})
		}
	}
	if s.o.Registry != nil {
		for _, ls := range s.o.Registry.List() {
			info := ls.Info()
			if info.UserID != u.ID {
				continue
			}
			if s.emit(r, audit.Event{Type: audit.TSessionTerminated, Severity: audit.SevNotice, Session: info.ID,
				Subject: &audit.Subject{Kind: "session", ID: info.ID, Name: info.TargetName, Login: info.Login}, Data: map[string]any{"reason": reason}}) == nil {
				_ = ls.Terminate("Ferret: your account was " + reason)
			}
		}
	}
	_, _ = s.st.DeleteUserWebSessions(ctx, u.ID)
	_ = s.st.DeleteUserAPITokens(ctx, u.ID)
}

func (s *Server) deleteUser(w http.ResponseWriter, r *http.Request) {
	u, err := s.loadUser(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if u.ID == pr(r).id.UserID {
		s.fail(w, r, fmt.Errorf("%w: you cannot delete yourself", auth.ErrConflict))
		return
	}
	if s.lastAdmin(r, u) {
		s.fail(w, r, fmt.Errorf("%w: cannot delete the last administrator", auth.ErrConflict))
		return
	}
	// deleting a staff account revokes its staff role: privileged (H2)
	roles, _ := s.st.UserRoles(r.Context(), u.ID)
	if admin, auditor := staffRoles(roles); admin || auditor {
		p, err := s.gatePrivileged(r, propUserDelete+u.ID, "deletion of user "+u.Name, map[string]any{"before": nonNil(roles), "after": nil},
			privValue{Affected: []string{u.ID}}, r.URL.Query().Get("reason"))
		if err != nil {
			s.fail(w, r, err)
			return
		}
		if p != nil {
			writeProposal(w, p, nil)
			return
		}
	}
	if err := s.applyUserDelete(r, u.ID, nil); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) applyUserDelete(r *http.Request, userID string, p *store.Proposal) error {
	u, err := s.st.GetUser(r.Context(), userID)
	if err != nil {
		return err
	}
	if s.lastAdmin(r, u) {
		return fmt.Errorf("%w: cannot delete the last administrator", auth.ErrConflict)
	}
	roles, _ := s.st.UserRoles(r.Context(), u.ID)
	admin, auditor := staffRoles(roles)
	sev := audit.SevNotice
	if admin || auditor {
		sev = audit.SevHigh
	}
	if err := s.emit(r, audit.Event{Type: audit.TUserChanged, Severity: sev, Subject: userSubject(u),
		Data: proposalData(map[string]any{"action": "delete", "diff": Diff(userAudit(u), nil), "roles": nonNil(roles)}, p)}); err != nil {
		return err
	}
	s.cutOff(r, u, "deleted")
	if err := s.st.DeleteUser(r.Context(), u.ID); err != nil {
		return err
	}
	if admin || auditor {
		s.notifyStaffChange(r, "staff account "+u.Name+" (deleted)", []staffDelta{{UserID: u.ID, Name: u.Name, Before: roles, After: []string{}}}, p)
	}
	return nil
}

func (s *Server) setUserRoles(w http.ResponseWriter, r *http.Request) {
	u, err := s.loadUser(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var req struct {
		Roles []string `json:"roles"`
	}
	if err := decode(r, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	roles, err := s.validRoles(r, req.Roles)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	before, _ := s.st.SubjectRoles(r.Context(), "user", u.ID)
	ch := &roleChange{userDirect: map[string][]string{u.ID: roles}}
	s.privilegedRoleOp(w, r, ch, []string{u.ID}, false, propUserRoles+u.ID, "roles of user "+u.Name,
		map[string]any{"before": nonNil(before), "after": roles}, privValue{Roles: roles},
		func() error { return s.applyUserRoles(r, u.ID, roles, nil) },
		func() any { return map[string]any{"roles": roles} })
}

// validRoles checks role names and normalises the list.
func (s *Server) validRoles(r *http.Request, roles []string) ([]string, error) {
	valid, err := s.st.ListRoles(r.Context())
	if err != nil {
		return nil, err
	}
	roles = slices.Compact(slices.Sorted(slices.Values(roles)))
	for _, ro := range roles {
		if !slices.Contains(valid, ro) {
			return nil, badRequest("unknown role %q", ro)
		}
	}
	return nonNil(roles), nil
}

// privilegedRoleOp validates a role/membership change and applies it directly, or – when it grants
// or revokes admin/auditor – gates it (dual-control proposal or re-auth, see gatePrivileged).
func (s *Server) privilegedRoleOp(w http.ResponseWriter, r *http.Request, ch *roleChange, affected []string, force bool, key, label string,
	display map[string]any, v privValue, apply func() error, ok func() any) {
	ds, err := s.staffDeltas(r.Context(), affected, ch)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if len(ds) > 0 || force {
		v.Affected = deltaIDs(ds)
		display["staff_changes"] = ds
		p, err := s.gatePrivileged(r, key, label, display, v, r.URL.Query().Get("reason"))
		if err != nil {
			s.fail(w, r, err)
			return
		}
		if p != nil {
			writeProposal(w, p, nil)
			return
		}
	}
	if err := apply(); err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, ok())
}

func (s *Server) disableUser(w http.ResponseWriter, r *http.Request) {
	u, err := s.loadUser(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if u.ID == pr(r).id.UserID {
		s.fail(w, r, fmt.Errorf("%w: you cannot disable yourself", auth.ErrConflict))
		return
	}
	if s.lastAdmin(r, u) {
		s.fail(w, r, fmt.Errorf("%w: cannot disable the last administrator", auth.ErrConflict))
		return
	}
	if u.Status == core.UserDisabled {
		writeJSON(w, http.StatusOK, s.userView(r, u))
		return
	}
	roles, _ := s.st.UserRoles(r.Context(), u.ID)
	admin, auditor := staffRoles(roles)
	sev := audit.SevNotice
	if admin || auditor {
		sev = audit.SevHigh // disabling is protective and therefore not gated, but always reported
	}
	if err := s.emit(r, audit.Event{Type: audit.TUserChanged, Severity: sev, Subject: userSubject(u), Data: map[string]any{"action": "disable", "roles": nonNil(roles)}}); err != nil {
		s.fail(w, r, err)
		return
	}
	u.Status = core.UserDisabled
	if err := s.st.UpdateUser(r.Context(), u); err != nil {
		s.fail(w, r, err)
		return
	}
	s.cutOff(r, u, "disabled")
	if admin || auditor {
		s.notifyAuditors(r, audit.TUserChanged, "Staff account disabled", fmt.Sprintf("%s disabled the account %s (%v).", pr(r).id.UserName, u.Name, roles))
	}
	writeJSON(w, http.StatusOK, s.userView(r, u))
}

func (s *Server) enableUser(w http.ResponseWriter, r *http.Request) {
	u, err := s.loadUser(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if err := s.emit(r, audit.Event{Type: audit.TUserChanged, Severity: audit.SevNotice, Subject: userSubject(u), Data: map[string]any{"action": "enable"}}); err != nil {
		s.fail(w, r, err)
		return
	}
	u.Status = core.UserActive
	if err := s.st.UpdateUser(r.Context(), u); err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, s.userView(r, u))
}

// ---------- groups ----------

// GroupView adds members, roles and managed_by.
type GroupView struct {
	*core.Group
	Members   []string `json:"members"`
	Roles     []string `json:"roles"`
	ManagedBy string   `json:"managed_by"`
}

func (s *Server) groupView(r *http.Request, g *core.Group) GroupView {
	m, _ := s.st.GroupMembers(r.Context(), g.ID)
	ro, _ := s.st.SubjectRoles(r.Context(), "group", g.ID)
	mb, _ := s.st.GroupManagedBy(r.Context(), g.ID)
	if mb == "" {
		mb = core.ManagedByUI
	}
	return GroupView{g, nonNil(m), nonNil(ro), mb}
}

func (s *Server) listGroups(w http.ResponseWriter, r *http.Request) {
	gs, err := s.st.ListGroups(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := make([]GroupView, 0, len(gs))
	for _, g := range gs {
		out = append(out, s.groupView(r, g))
	}
	writeJSON(w, http.StatusOK, paginate(r, out))
}

func (s *Server) loadGroup(r *http.Request) (*core.Group, string, error) {
	g, err := s.st.GetGroup(r.Context(), chi.URLParam(r, "id"))
	if errors.Is(err, store.ErrNotFound) {
		g, err = s.st.GetGroupByName(r.Context(), chi.URLParam(r, "id"))
	}
	if err != nil {
		return nil, "", err
	}
	mb, _ := s.st.GroupManagedBy(r.Context(), g.ID)
	return g, mb, nil
}

func (s *Server) getGroup(w http.ResponseWriter, r *http.Request) {
	g, _, err := s.loadGroup(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, s.groupView(r, g))
}

var groupNameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9 ._:/-]{0,127}$`)

func (s *Server) createGroup(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name      string `json:"name"`
		ManagedBy string `json:"managed_by"`
	}
	if err := decode(r, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	if !groupNameRe.MatchString(req.Name) {
		s.fail(w, r, badRequest("invalid group name"))
		return
	}
	mb, err := managedBy(r, "", req.ManagedBy)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	g := &core.Group{ID: ids.New(ids.Group), Name: req.Name, Source: "local"}
	if err := s.emit(r, audit.Event{Type: audit.TConfigChanged, Subject: &audit.Subject{Kind: "group", ID: g.ID, Name: g.Name}, Data: map[string]any{"action": "create", "managed_by": mb}}); err != nil {
		s.fail(w, r, err)
		return
	}
	if err := s.st.CreateGroup(r.Context(), g); err != nil {
		s.fail(w, r, err)
		return
	}
	_ = s.st.SetGroupManagedBy(r.Context(), g.ID, mb)
	writeJSON(w, http.StatusCreated, s.groupView(r, g))
}

func (s *Server) groupWritable(w http.ResponseWriter, r *http.Request, g *core.Group, mb, requested string) bool {
	if g.Source == "idp" {
		s.fail(w, r, fmt.Errorf("%w: groups from the identity provider are synchronised on login", auth.ErrConflict))
		return false
	}
	if _, err := managedBy(r, mb, requested); err != nil {
		s.fail(w, r, conflictMsg(err))
		return false
	}
	return true
}

func (s *Server) updateGroup(w http.ResponseWriter, r *http.Request) {
	g, mb, err := s.loadGroup(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var req struct {
		Name      string `json:"name"`
		ManagedBy string `json:"managed_by"`
	}
	if err := decode(r, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	if !s.groupWritable(w, r, g, mb, req.ManagedBy) {
		return
	}
	if !groupNameRe.MatchString(req.Name) {
		s.fail(w, r, badRequest("invalid group name"))
		return
	}
	if err := s.emit(r, audit.Event{Type: audit.TConfigChanged, Subject: &audit.Subject{Kind: "group", ID: g.ID, Name: req.Name},
		Data: map[string]any{"action": "rename", "before": g.Name, "after": req.Name}}); err != nil {
		s.fail(w, r, err)
		return
	}
	g.Name = req.Name
	if err := s.st.UpdateGroup(r.Context(), g); err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, s.groupView(r, g))
}

func (s *Server) deleteGroup(w http.ResponseWriter, r *http.Request) {
	g, mb, err := s.loadGroup(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if _, err := managedBy(r, mb, r.URL.Query().Get("managed_by")); err != nil {
		s.fail(w, r, conflictMsg(err))
		return
	}
	// deleting a group that carries a staff role revokes it from its members: privileged (H2)
	roles, _ := s.st.SubjectRoles(r.Context(), "group", g.ID)
	if admin, auditor := staffRoles(roles); admin || auditor {
		members, _ := s.st.GroupMembers(r.Context(), g.ID)
		ds, err := s.staffDeltas(r.Context(), members, &roleChange{groupMembers: map[string][]string{g.ID: {}}})
		if err != nil {
			s.fail(w, r, err)
			return
		}
		p, err := s.gatePrivileged(r, propGroupDelete+g.ID, "deletion of group "+g.Name,
			map[string]any{"before": nonNil(roles), "after": nil, "staff_changes": ds}, privValue{Affected: deltaIDs(ds)}, r.URL.Query().Get("reason"))
		if err != nil {
			s.fail(w, r, err)
			return
		}
		if p != nil {
			writeProposal(w, p, nil)
			return
		}
	}
	if err := s.applyGroupDelete(r, g.ID, nil); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) applyGroupDelete(r *http.Request, groupID string, p *store.Proposal) error {
	ctx := r.Context()
	g, err := s.st.GetGroup(ctx, groupID)
	if err != nil {
		return err
	}
	members, _ := s.st.GroupMembers(ctx, groupID)
	ds, err := s.staffDeltas(ctx, members, &roleChange{groupMembers: map[string][]string{groupID: {}}})
	if err != nil {
		return err
	}
	sev := audit.SevNotice
	if len(ds) > 0 {
		sev = audit.SevHigh
	}
	if err := s.emit(r, audit.Event{Type: audit.TConfigChanged, Severity: sev, Subject: &audit.Subject{Kind: "group", ID: g.ID, Name: g.Name}, Data: proposalData(map[string]any{"action": "delete"}, p)}); err != nil {
		return err
	}
	if err := s.st.DeleteGroup(ctx, g.ID); err != nil {
		return err
	}
	if len(ds) > 0 {
		s.notifyStaffChange(r, "group "+g.Name+" (deleted)", ds, p)
	}
	return nil
}

func (s *Server) setGroupMembers(w http.ResponseWriter, r *http.Request) {
	g, mb, err := s.loadGroup(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var req struct {
		UserIDs   []string `json:"user_ids"`
		ManagedBy string   `json:"managed_by"`
	}
	if err := decode(r, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	if !s.groupWritable(w, r, g, mb, req.ManagedBy) {
		return
	}
	req.UserIDs = slices.Compact(slices.Sorted(slices.Values(req.UserIDs)))
	for _, id := range req.UserIDs {
		if _, err := s.st.GetUser(r.Context(), id); err != nil {
			s.fail(w, r, badRequest("unknown user %q", id))
			return
		}
	}
	before, _ := s.st.GroupMembers(r.Context(), g.ID)
	members := nonNil(req.UserIDs)
	ch := &roleChange{groupMembers: map[string][]string{g.ID: members}}
	s.privilegedRoleOp(w, r, ch, append(slices.Clone(before), members...), false, propGroupMembers+g.ID, "members of group "+g.Name,
		map[string]any{"before": nonNil(before), "after": members}, privValue{UserIDs: members},
		func() error { return s.applyGroupMembers(r, g.ID, members, nil) },
		func() any { return s.groupView(r, g) })
}

func (s *Server) setGroupRoles(w http.ResponseWriter, r *http.Request) {
	g, mb, err := s.loadGroup(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var req struct {
		Roles     []string `json:"roles"`
		ManagedBy string   `json:"managed_by"`
	}
	if err := decode(r, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	if _, err := managedBy(r, mb, req.ManagedBy); err != nil {
		s.fail(w, r, conflictMsg(err))
		return
	}
	roles, err := s.validRoles(r, req.Roles)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	before, _ := s.st.SubjectRoles(r.Context(), "group", g.ID)
	members, _ := s.st.GroupMembers(r.Context(), g.ID)
	ch := &roleChange{groupRoles: map[string][]string{g.ID: roles}}
	ba, bu := staffRoles(before)
	aa, au := staffRoles(roles)
	// binding or removing a staff role on a group is privileged even if no current member's roles
	// change: whoever joins the group later becomes staff
	s.privilegedRoleOp(w, r, ch, members, ba != aa || bu != au, propGroupRoles+g.ID, "roles of group "+g.Name,
		map[string]any{"before": nonNil(before), "after": roles}, privValue{Roles: roles},
		func() error { return s.applyGroupRoles(r, g.ID, roles, nil) },
		func() any { return map[string]any{"roles": roles} })
}

// ---------- identity providers ----------

func (s *Server) listIdPs(w http.ResponseWriter, r *http.Request) {
	out := []map[string]any{}
	for _, p := range s.cfg.OIDC {
		auto := p.AutoCreate == nil || *p.AutoCreate
		out = append(out, map[string]any{"id": p.ID, "name": p.Name, "issuer": p.Issuer, "client_id": p.ClientID, "scopes": p.Scopes,
			"groups_claim": p.GroupsClaim, "username_claim": p.UsernameClaim, "group_map": p.GroupMap, "role_map": p.RoleMap,
			"allowed_groups": nonNil(p.AllowedGroups), "auto_create": auto})
	}
	writeJSON(w, http.StatusOK, paginate(r, out))
}

func (s *Server) previewIdP(w http.ResponseWriter, r *http.Request) {
	pc := s.o.Auth.OIDC.ProviderConfig(chi.URLParam(r, "id"))
	if pc == nil {
		s.fail(w, r, store.ErrNotFound)
		return
	}
	name := r.URL.Query().Get("user")
	u, err := s.st.GetUserByName(r.Context(), name)
	if err != nil {
		u, err = s.st.GetUser(r.Context(), name)
	}
	if err != nil {
		s.fail(w, r, store.ErrNotFound)
		return
	}
	all, err := s.st.IdentityClaims(r.Context(), u.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	claims, ok := all[pc.ID]
	if !ok {
		s.fail(w, r, fmt.Errorf("%w: the user has not signed in with this provider yet", store.ErrNotFound))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"claims": claims, "mapping": auth.MapClaims(pc, claims)})
}

// ---------- policies ----------

func (s *Server) listPolicies(w http.ResponseWriter, r *http.Request) {
	ps, err := s.st.ListPolicies(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, paginate(r, nonNil(ps)))
}

func (s *Server) loadPolicy(r *http.Request) (*core.Policy, error) {
	p, err := s.st.GetPolicy(r.Context(), chi.URLParam(r, "id"))
	if errors.Is(err, store.ErrNotFound) {
		p, err = s.st.GetPolicyByName(r.Context(), chi.URLParam(r, "id"))
	}
	return p, err
}

func (s *Server) getPolicy(w http.ResponseWriter, r *http.Request) {
	p, err := s.loadPolicy(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, p)
}

func (s *Server) createPolicy(w http.ResponseWriter, r *http.Request) {
	var p core.Policy
	p.Enabled = true
	if err := decode(r, &p); err != nil {
		s.fail(w, r, err)
		return
	}
	mb, err := managedBy(r, "", p.ManagedBy)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	p.ID, p.ManagedBy = ids.New(ids.Policy), mb
	if err := policy.Validate(&p); err != nil {
		s.fail(w, r, badRequest("%v", err))
		return
	}
	if err := s.emit(r, audit.Event{Type: audit.TPolicyChanged, Severity: audit.SevNotice, Subject: &audit.Subject{Kind: "policy", ID: p.ID, Name: p.Name},
		Data: map[string]any{"action": "create", "diff": Diff(nil, &p)}}); err != nil {
		s.fail(w, r, err)
		return
	}
	if err := s.st.CreatePolicy(r.Context(), &p); err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, &p)
}

func (s *Server) updatePolicy(w http.ResponseWriter, r *http.Request) {
	old, err := s.loadPolicy(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	body, err := readBody(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var p core.Policy
	if r.Method == http.MethodPatch {
		b, _ := json.Marshal(old)
		_ = json.Unmarshal(b, &p)
	}
	p.ManagedBy = ""
	if err := json.Unmarshal(body, &p); err != nil {
		s.fail(w, r, badRequest("invalid JSON"))
		return
	}
	if p.ManagedBy, err = managedBy(r, old.ManagedBy, p.ManagedBy); err != nil {
		s.fail(w, r, conflictMsg(err))
		return
	}
	p.ID, p.CreatedAt = old.ID, old.CreatedAt
	if err := policy.Validate(&p); err != nil {
		s.fail(w, r, badRequest("%v", err))
		return
	}
	if err := s.emit(r, audit.Event{Type: audit.TPolicyChanged, Severity: audit.SevNotice, Subject: &audit.Subject{Kind: "policy", ID: p.ID, Name: p.Name},
		Data: map[string]any{"action": "update", "diff": Diff(old, &p)}}); err != nil {
		s.fail(w, r, err)
		return
	}
	if err := s.st.UpdatePolicy(r.Context(), &p); err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, &p)
}

func (s *Server) deletePolicy(w http.ResponseWriter, r *http.Request) {
	p, err := s.loadPolicy(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if _, err := managedBy(r, p.ManagedBy, r.URL.Query().Get("managed_by")); err != nil {
		s.fail(w, r, conflictMsg(err))
		return
	}
	if err := s.emit(r, audit.Event{Type: audit.TPolicyChanged, Severity: audit.SevNotice, Subject: &audit.Subject{Kind: "policy", ID: p.ID, Name: p.Name},
		Data: map[string]any{"action": "delete", "diff": Diff(p, nil)}}); err != nil {
		s.fail(w, r, err)
		return
	}
	if err := s.st.DeletePolicy(r.Context(), p.ID); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) simulate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		User        string   `json:"user"`
		Target      string   `json:"target"`
		Login       string   `json:"login"`
		Action      string   `json:"action"`
		ForwardDest string   `json:"forward_dest"`
		SourceIP    string   `json:"source_ip"`
		At          string   `json:"at"`
		ACR         string   `json:"acr"`
		AMR         []string `json:"amr"`
	}
	if err := decode(r, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	ctx := r.Context()
	u, err := s.st.GetUserByName(ctx, req.User)
	if err != nil {
		if u, err = s.st.GetUser(ctx, req.User); err != nil {
			s.fail(w, r, badRequest("unknown user %q", req.User))
			return
		}
	}
	t, err := s.st.GetTargetByName(ctx, req.Target)
	if err != nil {
		if t, err = s.st.GetTarget(ctx, req.Target); err != nil {
			s.fail(w, r, badRequest("unknown target %q", req.Target))
			return
		}
	}
	id, err := s.st.IdentityFor(ctx, u, core.AuthCert)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	id.ACR, id.AMR = req.ACR, req.AMR
	if req.SourceIP != "" {
		ip, err := netip.ParseAddr(req.SourceIP)
		if err != nil {
			s.fail(w, r, badRequest("invalid source_ip"))
			return
		}
		id.SourceIP = ip
	}
	at, err := parseTimeParam(req.At)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if at.IsZero() {
		at = s.now()
	}
	action := core.Action(req.Action)
	if action == "" {
		action = core.ActionShell
	}
	login := req.Login
	if login == "" {
		if ls, _ := s.o.Policy.Logins(ctx, id, t); len(ls) > 0 && ls[0] != "*" {
			login = ls[0]
		}
	}
	d, err := s.o.Policy.Authorize(ctx, core.AccessQuery{Identity: id, Target: t, Login: login, Action: action, ForwardDest: req.ForwardDest, Time: at})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, d)
}

// ---------- CA ----------

func authorized(k ssh.PublicKey) string {
	if k == nil {
		return ""
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
}

func (s *Server) getCA(w http.ResponseWriter, r *http.Request) {
	if s.o.CA == nil {
		writeErr(w, http.StatusServiceUnavailable, CodeInternal, "CA unavailable")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"user_ca": authorized(s.o.CA.UserCAPublicKey()), "host_ca": authorized(s.o.CA.HostCAPublicKey()),
		"target_ca": authorized(s.o.CA.TargetCAPublicKey()), "known_hosts_line": s.knownHosts(),
	})
}

func (s *Server) rotateCA(w http.ResponseWriter, r *http.Request) {
	if s.o.CA == nil {
		writeErr(w, http.StatusServiceUnavailable, CodeInternal, "CA unavailable")
		return
	}
	var req struct {
		Which string `json:"which"`
	}
	if err := decode(r, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	if req.Which != "user" && req.Which != "host" && req.Which != "target" {
		s.fail(w, r, badRequest("which must be user, host or target"))
		return
	}
	if err := s.emit(r, audit.Event{Type: audit.TConfigChanged, Severity: audit.SevHigh, Subject: &audit.Subject{Kind: "key", Name: "ca." + req.Which},
		Data: map[string]any{"action": "rotate"}}); err != nil {
		s.fail(w, r, err)
		return
	}
	if err := s.o.CA.Rotate(r.Context(), req.Which); err != nil {
		s.fail(w, r, err)
		return
	}
	s.notifyAuditors(r, audit.TConfigChanged, "CA rotated", fmt.Sprintf("%s rotated the %s CA.", pr(r).id.UserName, req.Which))
	s.getCA(w, r)
}

func (s *Server) notifyAuditors(r *http.Request, event, title, body string) {
	if s.o.Notifier != nil {
		s.o.Notifier.Notify(r.Context(), notify.Message{Event: event, Severity: audit.SevHigh, Title: title, Body: body, To: []string{notify.ToAuditors}})
	}
}
