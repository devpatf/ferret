// Package jit implements just-in-time access (spec §7): access requests, approvals by the approvers
// named in the policy's require_approval, time-limited grants, revocation (terminating live sessions
// that depended on the grant), expiry, and tickets for external people.
package jit

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"time"

	"github.com/devpatf/ferret/internal/audit"
	"github.com/devpatf/ferret/internal/config"
	"github.com/devpatf/ferret/internal/core"
	"github.com/devpatf/ferret/internal/ids"
	"github.com/devpatf/ferret/internal/notify"
	"github.com/devpatf/ferret/internal/policy"
	"github.com/devpatf/ferret/internal/store"
)

// Errors (mapped to API error codes).
var (
	ErrNotFound   = errors.New("not found")
	ErrForbidden  = errors.New("forbidden")
	ErrConflict   = errors.New("conflict")
	ErrBadRequest = errors.New("bad request")
)

// Notifier is implemented by *notify.Notifier.
type Notifier interface {
	Notify(ctx context.Context, m notify.Message)
}

// Options configures the service.
type Options struct {
	Config   *config.Config
	Store    *store.Store
	Authz    core.Authorizer
	Audit    audit.Emitter
	Notifier Notifier // may be nil
	Registry core.SessionRegistry
	Logger   *slog.Logger
	Now      func() time.Time
	// RequestTTL is how long a pending request stays open (default 24h).
	RequestTTL time.Duration
}

// Service implements JIT requests, grants and tickets.
type Service struct {
	o Options
}

func New(o Options) *Service {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	if o.RequestTTL <= 0 {
		o.RequestTTL = 24 * time.Hour
	}
	return &Service{o: o}
}

func actor(id *core.Identity) audit.Actor {
	a := audit.Actor{Kind: audit.ActorUser, ID: id.UserID, Name: id.UserName, Auth: id.Method, ACR: id.ACR}
	if id.SourceIP.IsValid() {
		a.IP = id.SourceIP.String()
	}
	if id.TokenID != "" {
		a.Auth = core.AuthAPIToken + ":" + id.TokenID
	}
	return a
}

var systemActor = audit.Actor{Kind: audit.ActorSystem, Name: "jit"}

func (s *Service) emit(ctx context.Context, e audit.Event) error {
	if e.Severity == "" {
		e.Severity = audit.SevInfo
	}
	_, err := s.o.Audit.Emit(ctx, e)
	return err
}

func (s *Service) notifyMsg(ctx context.Context, m notify.Message) {
	if s.o.Notifier != nil {
		s.o.Notifier.Notify(ctx, m)
	}
}

func (s *Service) url(path string) string {
	if s.o.Config == nil {
		return ""
	}
	return strings.TrimRight(s.o.Config.PublicURL, "/") + path
}

func (s *Service) target(ctx context.Context, ref string) (*core.Target, error) {
	t, err := s.o.Store.GetTargetByName(ctx, ref)
	if errors.Is(err, store.ErrNotFound) {
		t, err = s.o.Store.GetTarget(ctx, ref)
	}
	if errors.Is(err, store.ErrNotFound) {
		return nil, fmt.Errorf("%w: unknown target", ErrNotFound)
	}
	return t, err
}

// ---------- requests ----------

// Create files an access request. It is only possible when an allow rule matches but requires an
// approval that the user does not have yet.
func (s *Service) Create(ctx context.Context, id *core.Identity, targetRef, login string, dur time.Duration, reason string) (*core.AccessRequest, error) {
	reason = strings.TrimSpace(reason)
	if reason == "" || len(reason) > 1000 {
		return nil, fmt.Errorf("%w: a reason (max 1000 characters) is required", ErrBadRequest)
	}
	if !policy.ValidLogin(login) {
		return nil, fmt.Errorf("%w: invalid login", ErrBadRequest)
	}
	if dur <= 0 {
		return nil, fmt.Errorf("%w: duration must be positive", ErrBadRequest)
	}
	t, err := s.target(ctx, targetRef)
	if err != nil {
		return nil, err
	}
	d, err := s.o.Authz.Authorize(ctx, core.AccessQuery{Identity: id, Target: t, Login: login, Action: core.ActionConnect, Time: s.o.Now()})
	if err != nil {
		return nil, err
	}
	if d.Allowed {
		return nil, fmt.Errorf("%w: you already have access to %s@%s", ErrConflict, login, t.Name)
	}
	if d.NeedsApproval == nil {
		return nil, fmt.Errorf("%w: no policy allows requesting %s@%s", ErrForbidden, login, t.Name)
	}
	spec := d.NeedsApproval
	if spec.MaxDuration > 0 && dur > spec.MaxDuration.D() {
		return nil, fmt.Errorf("%w: duration exceeds the maximum of %s", ErrBadRequest, spec.MaxDuration.D())
	}
	// one open request per user/target/login
	open, err := s.o.Store.ListRequests(ctx, id.UserID, core.RequestPending, 200)
	if err != nil {
		return nil, err
	}
	for _, r := range open {
		if r.TargetID == t.ID && r.Login == login {
			return nil, fmt.Errorf("%w: a request for %s@%s is already pending", ErrConflict, login, t.Name)
		}
	}
	req := &core.AccessRequest{
		ID: ids.New(ids.Request), UserID: id.UserID, UserName: id.UserName, TargetID: t.ID, TargetName: t.Name, Login: login,
		Reason: reason, Duration: core.Duration(dur), Policy: d.Policy, Status: core.RequestPending, Required: max(1, spec.Count),
		CreatedAt: s.o.Now().UTC(), Approvals: []core.Approval{},
	}
	if err := s.emit(ctx, audit.Event{Type: audit.TRequestCreated, Severity: audit.SevNotice, Actor: actor(id),
		Subject: &audit.Subject{Kind: "target", ID: t.ID, Name: t.Name, Login: login}, Outcome: audit.OutcomePending,
		Data: map[string]any{"request_id": req.ID, "duration": req.Duration.String(), "reason": reason, "policy": d.Policy, "required": req.Required}}); err != nil {
		return nil, err
	}
	if err := s.o.Store.CreateRequest(ctx, req); err != nil {
		return nil, err
	}
	approvers, _ := s.approverNames(ctx, spec.Approvers, id.UserID)
	s.notifyMsg(ctx, notify.Message{Event: audit.TRequestCreated, Severity: "notice", To: []string{notify.ToApprovers}, Users: approvers,
		Title: fmt.Sprintf("Access request: %s@%s", login, t.Name), URL: s.url("/requests"),
		Body: fmt.Sprintf("%s requests %s@%s for %s: %s", id.UserName, login, t.Name, dur, reason),
		Data: map[string]any{"request_id": req.ID}})
	return req, nil
}

// matchSubjects mirrors the policy engine's subject matching for approvers.
func matchSubjects(sub core.Subjects, id *core.Identity) bool {
	for _, u := range sub.Users {
		if u == "*" || strings.EqualFold(u, id.UserName) {
			return true
		}
	}
	for _, g := range sub.Groups {
		for _, ig := range id.Groups {
			if strings.EqualFold(g, ig) {
				return true
			}
		}
	}
	for _, r := range sub.Roles {
		if id.HasRole(r) {
			return true
		}
	}
	return false
}

// approverNames resolves the approvers of a spec to active user names (excluding exclude).
func (s *Service) approverNames(ctx context.Context, sub core.Subjects, exclude string) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	add := func(u *core.User) {
		if u != nil && u.Active() && u.ID != exclude && !seen[u.ID] {
			seen[u.ID] = true
			out = append(out, u.Name)
		}
	}
	for _, n := range sub.Users {
		if u, err := s.o.Store.GetUserByName(ctx, n); err == nil {
			add(u)
		}
	}
	for _, gn := range sub.Groups {
		g, err := s.o.Store.GetGroupByName(ctx, gn)
		if err != nil {
			continue
		}
		members, _ := s.o.Store.GroupMembers(ctx, g.ID)
		for _, m := range members {
			if u, err := s.o.Store.GetUser(ctx, m); err == nil {
				add(u)
			}
		}
	}
	for _, r := range sub.Roles {
		us, _ := s.o.Store.UsersWithRole(ctx, r)
		for _, u := range us {
			add(u)
		}
	}
	return out, nil
}

func (s *Service) approvalSpec(ctx context.Context, r *core.AccessRequest) (*core.ApprovalSpec, error) {
	p, err := s.o.Store.GetPolicyByName(ctx, r.Policy)
	if err != nil || p.Conditions.RequireApproval == nil {
		return nil, fmt.Errorf("%w: the policy %q no longer requires approval", ErrConflict, r.Policy)
	}
	return p.Conditions.RequireApproval, nil
}

// CanDecide reports whether id may decide r: an approver of the policy and not the requester.
func (s *Service) CanDecide(ctx context.Context, id *core.Identity, r *core.AccessRequest) bool {
	if id.UserID == r.UserID {
		return false
	}
	spec, err := s.approvalSpec(ctx, r)
	return err == nil && matchSubjects(spec.Approvers, id)
}

// IsApprover reports whether id is named as approver in any enabled policy.
func (s *Service) IsApprover(ctx context.Context, id *core.Identity) bool {
	pols, err := s.o.Store.ListPolicies(ctx)
	if err != nil {
		return false
	}
	for _, p := range pols {
		if p.Enabled && p.Conditions.RequireApproval != nil && matchSubjects(p.Conditions.RequireApproval.Approvers, id) {
			return true
		}
	}
	return false
}

// List returns requests visible to id: admins see all, approvers those they may decide.
func (s *Service) List(ctx context.Context, id *core.Identity, status string) ([]*core.AccessRequest, error) {
	all, err := s.o.Store.ListRequests(ctx, "", status, 500)
	if err != nil {
		return nil, err
	}
	if id.HasRole(core.RoleAdmin) {
		return all, nil
	}
	out := []*core.AccessRequest{}
	for _, r := range all {
		if s.CanDecide(ctx, id, r) || s.hasDecided(r, id.UserID) {
			out = append(out, r)
		}
	}
	return out, nil
}

func (s *Service) hasDecided(r *core.AccessRequest, userID string) bool {
	for _, a := range r.Approvals {
		if a.UserID == userID {
			return true
		}
	}
	return false
}

// Decide records an approval or denial. Self-approval is impossible; the request is approved once
// the policy's count of distinct approvals is reached and a grant is created.
func (s *Service) Decide(ctx context.Context, id *core.Identity, reqID, decision, comment string) (*core.AccessRequest, error) {
	if decision != core.RequestApproved && decision != core.RequestDenied {
		return nil, fmt.Errorf("%w: decision must be approved or denied", ErrBadRequest)
	}
	r, err := s.o.Store.GetRequest(ctx, reqID)
	if err != nil {
		return nil, ErrNotFound
	}
	if r.UserID == id.UserID {
		return nil, fmt.Errorf("%w: you cannot decide your own request", ErrForbidden)
	}
	if !s.CanDecide(ctx, id, r) {
		return nil, fmt.Errorf("%w: you are not an approver for this request", ErrForbidden)
	}
	if r.Status != core.RequestPending {
		return nil, fmt.Errorf("%w: request is %s", ErrConflict, r.Status)
	}
	if s.hasDecided(r, id.UserID) {
		return nil, fmt.Errorf("%w: you already decided this request", ErrConflict)
	}
	now := s.o.Now().UTC()
	r.Approvals = append(r.Approvals, core.Approval{UserID: id.UserID, UserName: id.UserName, Decision: decision, Comment: truncate(comment, 1000), At: now})
	approvals := 0
	for _, a := range r.Approvals {
		if a.Decision == core.RequestApproved {
			approvals++
		}
	}
	data := map[string]any{"request_id": r.ID, "decision": decision, "approvals": approvals, "required": r.Required, "requester": r.UserName}
	if comment != "" {
		data["comment"] = truncate(comment, 1000)
	}
	var grant *core.Grant
	switch {
	case decision == core.RequestDenied:
		r.Status, r.DecidedAt = core.RequestDenied, &now
	case approvals >= r.Required:
		grant = &core.Grant{ID: ids.New(ids.Grant), UserID: r.UserID, TargetID: r.TargetID, Login: r.Login, ValidFrom: now,
			ValidUntil: now.Add(r.Duration.D()), Source: core.GrantFromRequest, RequestID: r.ID}
		r.Status, r.DecidedAt, r.GrantID = core.RequestApproved, &now, grant.ID
		data["grant_id"], data["valid_until"] = grant.ID, grant.ValidUntil
	}
	data["status"] = r.Status
	outcome := audit.OutcomeSuccess
	if decision == core.RequestDenied {
		outcome = audit.OutcomeDenied
	}
	if err := s.emit(ctx, audit.Event{Type: audit.TRequestDecided, Severity: audit.SevNotice, Actor: actor(id),
		Subject: &audit.Subject{Kind: "target", ID: r.TargetID, Name: r.TargetName, Login: r.Login}, Outcome: outcome, Data: data}); err != nil {
		return nil, err
	}
	if err := s.o.Store.UpdateRequest(ctx, r, core.RequestPending); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, fmt.Errorf("%w: request was decided concurrently", ErrConflict)
		}
		return nil, err
	}
	if grant != nil {
		if err := s.o.Store.CreateGrant(ctx, grant); err != nil {
			return nil, err
		}
	}
	if r.Status != core.RequestPending {
		s.notifyMsg(ctx, notify.Message{Event: audit.TRequestDecided, Severity: "notice", To: []string{notify.ToUser}, Users: []string{r.UserName},
			Title: fmt.Sprintf("Access request %s: %s@%s", r.Status, r.Login, r.TargetName), URL: s.url("/requests"),
			Body: fmt.Sprintf("%s %s your request for %s@%s.", id.UserName, decision, r.Login, r.TargetName), Data: map[string]any{"request_id": r.ID}})
	}
	return r, nil
}

// Cancel withdraws the caller's own pending request.
func (s *Service) Cancel(ctx context.Context, id *core.Identity, reqID string) (*core.AccessRequest, error) {
	r, err := s.o.Store.GetRequest(ctx, reqID)
	if err != nil || r.UserID != id.UserID {
		return nil, ErrNotFound
	}
	if r.Status != core.RequestPending {
		return nil, fmt.Errorf("%w: request is %s", ErrConflict, r.Status)
	}
	now := s.o.Now().UTC()
	r.Status, r.DecidedAt = core.RequestCanceled, &now
	if err := s.emit(ctx, audit.Event{Type: audit.TRequestDecided, Actor: actor(id), Subject: &audit.Subject{Kind: "target", ID: r.TargetID, Name: r.TargetName, Login: r.Login},
		Outcome: audit.OutcomeSuccess, Data: map[string]any{"request_id": r.ID, "decision": "canceled", "status": r.Status}}); err != nil {
		return nil, err
	}
	if err := s.o.Store.UpdateRequest(ctx, r, core.RequestPending); err != nil {
		return nil, fmt.Errorf("%w: request was decided concurrently", ErrConflict)
	}
	return r, nil
}

// ---------- grants ----------

// CanRevoke: admins, the grant's owner, and approvers of the originating request.
func (s *Service) CanRevoke(ctx context.Context, id *core.Identity, g *core.Grant) bool {
	if id.HasRole(core.RoleAdmin) || id.UserID == g.UserID {
		return true
	}
	if g.RequestID != "" {
		if r, err := s.o.Store.GetRequest(ctx, g.RequestID); err == nil {
			if spec, err := s.approvalSpec(ctx, r); err == nil && matchSubjects(spec.Approvers, id) {
				return true
			}
		}
	}
	return false
}

// RevokeGrant revokes a grant and terminates live sessions that are no longer authorised.
func (s *Service) RevokeGrant(ctx context.Context, id *core.Identity, grantID, reason string) error {
	g, err := s.o.Store.GetGrant(ctx, grantID)
	if err != nil {
		return ErrNotFound
	}
	if !s.CanRevoke(ctx, id, g) {
		return ErrNotFound
	}
	if g.RevokedAt != nil || !s.o.Now().Before(g.ValidUntil) {
		return fmt.Errorf("%w: grant is no longer active", ErrConflict)
	}
	t, _ := s.o.Store.GetTarget(ctx, g.TargetID)
	sub := &audit.Subject{Kind: "target", ID: g.TargetID, Login: g.Login}
	if t != nil {
		sub.Name = t.Name
	}
	if err := s.emit(ctx, audit.Event{Type: audit.TGrantRevoked, Severity: audit.SevNotice, Actor: actor(id), Subject: sub, Outcome: audit.OutcomeSuccess,
		Data: map[string]any{"grant_id": g.ID, "user_id": g.UserID, "reason": truncate(reason, 500)}}); err != nil {
		return err
	}
	if err := s.o.Store.RevokeGrant(ctx, g.ID); err != nil {
		return err
	}
	if g.RequestID != "" {
		if r, err := s.o.Store.GetRequest(ctx, g.RequestID); err == nil && r.Status == core.RequestApproved {
			r.Status = core.RequestRevoked
			_ = s.o.Store.UpdateRequest(ctx, r, core.RequestApproved)
		}
	}
	s.enforce(ctx, g, "access grant revoked")
	return nil
}

// enforce re-authorises live sessions of the grant's user/target/login and terminates those that
// are no longer allowed.
func (s *Service) enforce(ctx context.Context, g *core.Grant, reason string) []string {
	if s.o.Registry == nil {
		return nil
	}
	var killed []string
	for _, ls := range s.o.Registry.List() {
		info := ls.Info()
		if info.UserID != g.UserID || info.TargetID != g.TargetID || info.Login != g.Login {
			continue
		}
		if s.stillAllowed(ctx, info) {
			continue
		}
		if err := s.emit(ctx, audit.Event{Type: audit.TSessionTerminated, Severity: audit.SevNotice, Actor: systemActor, Session: info.ID,
			Subject: &audit.Subject{Kind: "session", ID: info.ID, Name: info.TargetName, Login: info.Login}, Outcome: audit.OutcomeSuccess,
			Data: map[string]any{"reason": reason, "grant_id": g.ID}}); err != nil {
			continue
		}
		if ls.Terminate("Ferret: "+reason+". The session is being closed.") == nil {
			killed = append(killed, info.ID)
		}
	}
	return killed
}

func (s *Service) stillAllowed(ctx context.Context, info core.Session) bool {
	u, err := s.o.Store.GetUser(ctx, info.UserID)
	if err != nil || !u.Active() {
		return false
	}
	t, err := s.o.Store.GetTarget(ctx, info.TargetID)
	if err != nil {
		return false
	}
	id, err := s.o.Store.IdentityFor(ctx, u, core.AuthCert)
	if err != nil {
		return false
	}
	if ip, err := netip.ParseAddr(info.ClientIP); err == nil {
		id.SourceIP = ip
	}
	d, err := s.o.Authz.Authorize(ctx, core.AccessQuery{Identity: id, Target: t, Login: info.Login, Action: core.ActionConnect, Time: s.o.Now()})
	return err == nil && d.Allowed
}

// ---------- expiry ----------

const lastRunKey = "jit.last_expiry_run"

// ExpireOnce emits grant.expired for grants that ran out since the last run (terminating dependent
// sessions) and expires stale pending requests.
func (s *Service) ExpireOnce(ctx context.Context) error {
	now := s.o.Now().UTC()
	var last time.Time
	if err := s.o.Store.GetSetting(ctx, lastRunKey, &last); err != nil || last.IsZero() || last.After(now) {
		last = now.Add(-24 * time.Hour)
	}
	gs, err := s.o.Store.ExpiredGrantsSince(ctx, last, now)
	if err != nil {
		return err
	}
	for _, g := range gs {
		if err := s.emit(ctx, audit.Event{Type: audit.TGrantExpired, Actor: systemActor, Subject: &audit.Subject{Kind: "target", ID: g.TargetID, Login: g.Login},
			Outcome: audit.OutcomeSuccess, Data: map[string]any{"grant_id": g.ID, "user_id": g.UserID, "valid_until": g.ValidUntil}}); err != nil {
			return err
		}
		s.enforce(ctx, g, "access grant expired")
	}
	expired, err := s.o.Store.ExpirePendingRequests(ctx, now.Add(-s.o.RequestTTL), now)
	if err != nil {
		return err
	}
	for _, id := range expired {
		_ = s.emit(ctx, audit.Event{Type: audit.TRequestDecided, Actor: systemActor, Subject: &audit.Subject{Kind: "request", ID: id},
			Outcome: audit.OutcomeFailure, Data: map[string]any{"request_id": id, "decision": "expired", "status": core.RequestExpired}})
	}
	return s.o.Store.SetSetting(ctx, lastRunKey, now)
}

// Run executes ExpireOnce every 30 seconds until ctx is done.
func (s *Service) Run(ctx context.Context) error {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		if err := s.ExpireOnce(ctx); err != nil && ctx.Err() == nil {
			s.o.Logger.Warn("jit expiry", "err", err)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}

// ---------- tickets ----------

// Ticket limits.
const (
	MaxTicketValidity = 30 * 24 * time.Hour
	MaxTicketUses     = 100
)

// CreateTicket creates a ticket and returns it with its secret (shown once; only the hash is kept).
func (s *Service) CreateTicket(ctx context.Context, id *core.Identity, targetRef, login, label string, validFor time.Duration, uses int) (*core.Ticket, string, error) {
	if !policy.ValidLogin(login) {
		return nil, "", fmt.Errorf("%w: invalid login", ErrBadRequest)
	}
	if validFor <= 0 || validFor > MaxTicketValidity {
		return nil, "", fmt.Errorf("%w: valid_for must be between 1s and %s", ErrBadRequest, MaxTicketValidity)
	}
	if uses < 1 || uses > MaxTicketUses {
		return nil, "", fmt.Errorf("%w: uses must be 1..%d", ErrBadRequest, MaxTicketUses)
	}
	label = strings.TrimSpace(label)
	if label == "" || len(label) > 200 {
		return nil, "", fmt.Errorf("%w: a label (who the ticket is for) is required", ErrBadRequest)
	}
	t, err := s.target(ctx, targetRef)
	if err != nil {
		return nil, "", err
	}
	secret := ids.Secret(20)
	now := s.o.Now().UTC()
	tk := &core.Ticket{ID: ids.New(ids.Ticket), SecretHash: ids.HashSecret(secret), TargetID: t.ID, Login: login, Label: label,
		ValidUntil: now.Add(validFor), UsesLeft: uses, CreatedBy: id.UserID, CreatedAt: now}
	if err := s.emit(ctx, audit.Event{Type: audit.TTicketCreated, Severity: audit.SevNotice, Actor: actor(id),
		Subject: &audit.Subject{Kind: "target", ID: t.ID, Name: t.Name, Login: login}, Outcome: audit.OutcomeSuccess,
		Data: map[string]any{"ticket_id": tk.ID, "label": label, "valid_until": tk.ValidUntil, "uses": uses}}); err != nil {
		return nil, "", err
	}
	if err := s.o.Store.CreateTicket(ctx, tk); err != nil {
		return nil, "", err
	}
	return tk, secret, nil
}

// DeleteTicket revokes a ticket.
func (s *Service) DeleteTicket(ctx context.Context, id *core.Identity, ticketID string) error {
	tk, err := s.o.Store.GetTicket(ctx, ticketID)
	if err != nil {
		return ErrNotFound
	}
	if err := s.emit(ctx, audit.Event{Type: audit.TConfigChanged, Severity: audit.SevNotice, Actor: actor(id), Subject: &audit.Subject{Kind: "ticket", ID: tk.ID, Name: tk.Label},
		Outcome: audit.OutcomeSuccess, Data: map[string]any{"action": "delete", "target_id": tk.TargetID, "login": tk.Login}}); err != nil {
		return err
	}
	return s.o.Store.DeleteTicket(ctx, tk.ID)
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
