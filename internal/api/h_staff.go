package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/devpatf/ferret/internal/audit"
	"github.com/devpatf/ferret/internal/auth"
	"github.com/devpatf/ferret/internal/config"
	"github.com/devpatf/ferret/internal/core"
	"github.com/devpatf/ferret/internal/store"
)

// Separation of duties (spec §9.7, owner decisions on review finding H2):
//
//   - admin and auditor are mutually exclusive on one user (directly or via groups);
//   - granting or revoking admin/auditor (directly, via group roles or group membership) and
//     password resets of staff accounts are "privileged changes": with security.dual_control on they
//     become dual-control proposals, with it off they need a re-auth; they always emit high-severity
//     events and notify all auditors;
//   - the approver of a proposal must be a different person: not the proposer, not an account the
//     proposer created or promoted (and vice versa), not an account the change is about.

// Proposal key prefixes of privileged changes (settings use their setting key).
const (
	propUserRoles    = "user.roles:"
	propUserPassword = "user.password:"
	propGroupRoles   = "group.roles:"
	propGroupMembers = "group.members:"
	propUserDelete   = "user.delete:"
	propGroupDelete  = "group.delete:"
)

func isPrivilegedProposal(key string) bool {
	for _, p := range []string{propUserRoles, propUserPassword, propGroupRoles, propGroupMembers, propUserDelete, propGroupDelete} {
		if strings.HasPrefix(key, p) {
			return true
		}
	}
	return false
}

// privValue is the (encrypted) value of a privileged-change proposal.
type privValue struct {
	Roles        []string `json:"roles,omitempty"`
	UserIDs      []string `json:"user_ids,omitempty"`
	PasswordHash string   `json:"password_hash,omitempty"`
	// Affected are the accounts whose staff roles (or password) the change touches; they may not
	// approve it.
	Affected []string `json:"affected,omitempty"`
}

func staffRoles(roles []string) (admin, auditor bool) {
	return slices.Contains(roles, core.RoleAdmin), slices.Contains(roles, core.RoleAuditor)
}

// stripConflictingStaff removes both staff roles from an identity that holds admin and auditor at
// the same time (misconfiguration, e.g. via IdP groups): such an account gets neither.
func stripConflictingStaff(id *core.Identity) {
	if id == nil || !id.HasRole(core.RoleAdmin) || !id.HasRole(core.RoleAuditor) {
		return
	}
	id.Roles = slices.DeleteFunc(slices.Clone(id.Roles), func(r string) bool { return r == core.RoleAdmin || r == core.RoleAuditor })
}

// roleChange is a hypothetical change of role bindings or group memberships.
type roleChange struct {
	userDirect   map[string][]string // user id → new direct roles
	groupRoles   map[string][]string // group id → new roles
	groupMembers map[string][]string // group id → new member ids
}

// effectiveRoles computes the roles userID would hold after ch.
func (s *Server) effectiveRoles(ctx context.Context, userID string, ch *roleChange) ([]string, error) {
	direct, ok := ch.userDirect[userID]
	if !ok {
		var err error
		if direct, err = s.st.SubjectRoles(ctx, "user", userID); err != nil {
			return nil, err
		}
	}
	groups, err := s.st.UserGroupIDs(ctx, userID)
	if err != nil {
		return nil, err
	}
	for gid, members := range ch.groupMembers {
		in := slices.Contains(members, userID)
		has := slices.Contains(groups, gid)
		if in && !has {
			groups = append(groups, gid)
		} else if !in && has {
			groups = slices.DeleteFunc(groups, func(g string) bool { return g == gid })
		}
	}
	out := slices.Clone(direct)
	for _, gid := range groups {
		gr, ok := ch.groupRoles[gid]
		if !ok {
			if gr, err = s.st.SubjectRoles(ctx, "group", gid); err != nil {
				return nil, err
			}
		}
		out = append(out, gr...)
	}
	return slices.Compact(slices.Sorted(slices.Values(out))), nil
}

// staffDelta is a change of a user's staff roles.
type staffDelta struct {
	UserID string   `json:"user_id"`
	Name   string   `json:"name"`
	Before []string `json:"before"`
	After  []string `json:"after"`
	gains  bool     // gains admin or auditor
}

// staffDeltas validates ch for the affected users (mutual exclusion, at least one active admin)
// and returns the users whose admin/auditor roles change.
func (s *Server) staffDeltas(ctx context.Context, affected []string, ch *roleChange) ([]staffDelta, error) {
	var out []staffDelta
	adminDiff := 0
	for _, uid := range slices.Compact(slices.Sorted(slices.Values(affected))) {
		u, err := s.st.GetUser(ctx, uid)
		if err != nil {
			continue // unknown ids are reported by the caller
		}
		before, err := s.st.UserRoles(ctx, uid)
		if err != nil {
			return nil, err
		}
		after, err := s.effectiveRoles(ctx, uid, ch)
		if err != nil {
			return nil, err
		}
		ba, bu := staffRoles(before)
		aa, au := staffRoles(after)
		if aa && au && !(ba && bu) {
			return nil, badRequest("the roles admin and auditor are mutually exclusive (user %s would hold both)", u.Name)
		}
		if ba == aa && bu == au {
			continue
		}
		if u.Active() {
			if ba && !aa {
				adminDiff--
			} else if !ba && aa {
				adminDiff++
			}
		}
		out = append(out, staffDelta{UserID: uid, Name: u.Name, Before: nonNil(before), After: nonNil(after), gains: (aa && !ba) || (au && !bu)})
	}
	if adminDiff < 0 {
		n, err := s.st.CountUsersWithRole(ctx, core.RoleAdmin)
		if err != nil || n+adminDiff < 1 {
			return nil, fmt.Errorf("%w: at least one active administrator must remain", auth.ErrConflict)
		}
	}
	return out, nil
}

func deltaIDs(ds []staffDelta) []string {
	out := []string{}
	for _, d := range ds {
		out = append(out, d.UserID)
	}
	return out
}

// gatePrivileged decides how a privileged change proceeds. With dual control on it files a proposal
// and returns it; otherwise it requires a fresh interactive authentication (tokens never qualify)
// and returns nil, after which the caller applies the change itself.
func (s *Server) gatePrivileged(r *http.Request, key, subject string, display map[string]any, v privValue, reason string) (*store.Proposal, error) {
	if s.dualControlOn(r) {
		display["subject"] = subject
		return s.proposeValue(r, key, display, v, reason, subject)
	}
	p := pr(r)
	if p.sess == nil {
		return nil, fmt.Errorf("%w: changing admin/auditor roles or staff passwords requires an interactive re-authentication", auth.ErrReauthRequired)
	}
	if !s.o.Auth.FreshAuth(p.sess, config.ReauthWindow) {
		return nil, fmt.Errorf("%w: re-authenticate to change admin/auditor roles or staff passwords", auth.ErrReauthRequired)
	}
	return nil, nil
}

func (s *Server) dualControlOn(r *http.Request) bool {
	defs := s.settingDefs()
	return toBool(s.current(r, KeyDualControl, defs[KeyDualControl]))
}

// writeProposal answers 202 with a pending proposal.
func writeProposal(w http.ResponseWriter, p *store.Proposal, extra map[string]any) {
	body := map[string]any{"proposal": p, "proposals": []*store.Proposal{p}}
	for k, v := range extra {
		body[k] = v
	}
	writeJSON(w, http.StatusAccepted, body)
}

// recordGrants stores who promoted the accounts gaining a staff role (proposer and approver).
func (s *Server) recordGrants(r *http.Request, ds []staffDelta, p *store.Proposal) {
	by := []string{pr(r).id.UserID}
	if p != nil {
		by = append(by, p.ProposerID)
	}
	for _, d := range ds {
		if d.gains {
			_ = s.st.AddRoleGrantedBy(r.Context(), d.UserID, by...)
		}
	}
}

func (s *Server) notifyStaffChange(r *http.Request, what string, ds []staffDelta, p *store.Proposal) {
	by := pr(r).id.UserName
	if p != nil {
		by = p.ProposerName + " (approved by " + by + ")"
	}
	var parts []string
	for _, d := range ds {
		parts = append(parts, fmt.Sprintf("%s: %v → %v", d.Name, d.Before, d.After))
	}
	s.notifyAuditors(r, audit.TRoleChanged, "Privileged role changed", fmt.Sprintf("%s changed %s. %s", by, what, strings.Join(parts, "; ")))
}

func proposalData(data map[string]any, p *store.Proposal) map[string]any {
	if p != nil {
		data["proposal_id"], data["proposed_by"] = p.ID, p.ProposerName
	}
	return data
}

// ---------- apply functions (direct and on approval) ----------

func (s *Server) applyUserRoles(r *http.Request, userID string, roles []string, p *store.Proposal) error {
	ctx := r.Context()
	u, err := s.st.GetUser(ctx, userID)
	if err != nil {
		return err
	}
	ds, err := s.staffDeltas(ctx, []string{userID}, &roleChange{userDirect: map[string][]string{userID: roles}})
	if err != nil {
		return err
	}
	before, _ := s.st.SubjectRoles(ctx, "user", userID)
	sev := audit.SevNotice
	if len(ds) > 0 {
		sev = audit.SevHigh
	}
	if err := s.emit(r, audit.Event{Type: audit.TRoleChanged, Severity: sev, Subject: &audit.Subject{Kind: "user", ID: u.ID, Name: u.Name},
		Data: proposalData(map[string]any{"before": nonNil(before), "after": nonNil(roles)}, p)}); err != nil {
		return err
	}
	if err := s.st.SetSubjectRoles(ctx, "user", userID, roles); err != nil {
		return err
	}
	if len(ds) > 0 {
		s.recordGrants(r, ds, p)
		s.notifyStaffChange(r, "the roles of user "+u.Name, ds, p)
	}
	return nil
}

func (s *Server) applyGroupRoles(r *http.Request, groupID string, roles []string, p *store.Proposal) error {
	ctx := r.Context()
	g, err := s.st.GetGroup(ctx, groupID)
	if err != nil {
		return err
	}
	members, _ := s.st.GroupMembers(ctx, groupID)
	ds, err := s.staffDeltas(ctx, members, &roleChange{groupRoles: map[string][]string{groupID: roles}})
	if err != nil {
		return err
	}
	before, _ := s.st.SubjectRoles(ctx, "group", groupID)
	sev := audit.SevNotice
	ba, bu := staffRoles(before)
	aa, au := staffRoles(roles)
	if len(ds) > 0 || ba != aa || bu != au {
		sev = audit.SevHigh
	}
	if err := s.emit(r, audit.Event{Type: audit.TRoleChanged, Severity: sev, Subject: &audit.Subject{Kind: "group", ID: g.ID, Name: g.Name},
		Data: proposalData(map[string]any{"before": nonNil(before), "after": nonNil(roles)}, p)}); err != nil {
		return err
	}
	if err := s.st.SetSubjectRoles(ctx, "group", groupID, roles); err != nil {
		return err
	}
	if sev == audit.SevHigh {
		s.recordGrants(r, ds, p)
		s.notifyStaffChange(r, fmt.Sprintf("the roles of group %s from %v to %v", g.Name, before, roles), ds, p)
	}
	return nil
}

func (s *Server) applyGroupMembers(r *http.Request, groupID string, userIDs []string, p *store.Proposal) error {
	ctx := r.Context()
	g, err := s.st.GetGroup(ctx, groupID)
	if err != nil {
		return err
	}
	before, _ := s.st.GroupMembers(ctx, groupID)
	ds, err := s.staffDeltas(ctx, append(slices.Clone(before), userIDs...), &roleChange{groupMembers: map[string][]string{groupID: userIDs}})
	if err != nil {
		return err
	}
	sev := audit.SevNotice
	if len(ds) > 0 {
		sev = audit.SevHigh
	}
	if err := s.emit(r, audit.Event{Type: audit.TConfigChanged, Severity: sev, Subject: &audit.Subject{Kind: "group", ID: g.ID, Name: g.Name},
		Data: proposalData(map[string]any{"action": "members", "before": nonNil(before), "after": nonNil(userIDs)}, p)}); err != nil {
		return err
	}
	if err := s.st.SetGroupMembers(ctx, groupID, userIDs); err != nil {
		return err
	}
	if len(ds) > 0 {
		s.recordGrants(r, ds, p)
		s.notifyStaffChange(r, "the members of group "+g.Name, ds, p)
	}
	return nil
}

// applyPassword sets a (pre-hashed) password approved by dual control.
func (s *Server) applyPassword(r *http.Request, userID, hash string, p *store.Proposal) error {
	ctx := r.Context()
	u, err := s.st.GetUser(ctx, userID)
	if err != nil {
		return err
	}
	if u.Source != core.SourceLocal {
		return badRequest("SSO users have no password")
	}
	old := *u
	u.PasswordHash = hash
	if err := s.emit(r, audit.Event{Type: audit.TUserChanged, Severity: audit.SevHigh, Subject: userSubject(u),
		Data: proposalData(map[string]any{"action": "password.reset", "diff": Diff(userAudit(&old), userAudit(u))}, p)}); err != nil {
		return err
	}
	if err := s.st.UpdateUser(ctx, u); err != nil {
		return err
	}
	s.afterPasswordChange(r, u)
	s.notifyStaffPassword(r, u, p)
	return nil
}

func (s *Server) notifyStaffPassword(r *http.Request, u *core.User, p *store.Proposal) {
	by := pr(r).id.UserName
	if p != nil {
		by = p.ProposerName + " (approved by " + by + ")"
	}
	s.notifyAuditors(r, audit.TUserChanged, "Password of a staff account reset", fmt.Sprintf("%s reset the password of %s.", by, u.Name))
}

// afterPasswordChange ends the web sessions and API tokens of u after its password was changed or
// reset (L5); the caller's own session survives a change of its own password.
func (s *Server) afterPasswordChange(r *http.Request, u *core.User) {
	ctx := r.Context()
	keep := ""
	if p := pr(r); p.sess != nil && p.sess.User.ID == u.ID {
		keep = p.sess.Record.IDHash
	}
	n, _ := s.st.DeleteUserWebSessionsExcept(ctx, u.ID, keep)
	toks, _ := s.st.ListAPITokens(ctx, u.ID)
	if n > 0 || len(toks) > 0 {
		_ = s.emit(r, audit.Event{Type: audit.TAuthLogout, Severity: audit.SevNotice, Subject: userSubject(u),
			Data: map[string]any{"reason": "password_changed", "web_sessions": n, "api_tokens": len(toks)}})
	}
	_ = s.st.DeleteUserAPITokens(ctx, u.ID)
}

// applyPrivilegedProposal applies an approved privileged-change proposal.
func (s *Server) applyPrivilegedProposal(r *http.Request, p *store.Proposal, v privValue) error {
	switch {
	case strings.HasPrefix(p.Key, propUserRoles):
		return s.applyUserRoles(r, strings.TrimPrefix(p.Key, propUserRoles), nonNil(v.Roles), p)
	case strings.HasPrefix(p.Key, propGroupRoles):
		return s.applyGroupRoles(r, strings.TrimPrefix(p.Key, propGroupRoles), nonNil(v.Roles), p)
	case strings.HasPrefix(p.Key, propGroupMembers):
		return s.applyGroupMembers(r, strings.TrimPrefix(p.Key, propGroupMembers), nonNil(v.UserIDs), p)
	case strings.HasPrefix(p.Key, propUserPassword):
		return s.applyPassword(r, strings.TrimPrefix(p.Key, propUserPassword), v.PasswordHash, p)
	case strings.HasPrefix(p.Key, propUserDelete):
		return s.applyUserDelete(r, strings.TrimPrefix(p.Key, propUserDelete), p)
	case strings.HasPrefix(p.Key, propGroupDelete):
		return s.applyGroupDelete(r, strings.TrimPrefix(p.Key, propGroupDelete), p)
	}
	return badRequest("unknown proposal %q", p.Key)
}

func (s *Server) openPrivValue(p *store.Proposal) (privValue, error) {
	var v privValue
	raw, err := s.o.Box.Open("dualcontrol:"+p.ID, p.ValueEnc)
	if err != nil {
		return v, err
	}
	return v, json.Unmarshal(raw, &v)
}

// mayApprove enforces the "different person" rule for dual-control approvals.
func (s *Server) mayApprove(r *http.Request, p *store.Proposal) error {
	ctx := r.Context()
	me := pr(r).id.UserID
	if p.ProposerID == me {
		return fmt.Errorf("%w: a second person must decide this proposal", auth.ErrForbidden)
	}
	if s.related(ctx, me, p.ProposerID) || s.related(ctx, p.ProposerID, me) {
		return fmt.Errorf("%w: your account was created or promoted by the proposer (or the other way round); another person must approve", auth.ErrForbidden)
	}
	if isPrivilegedProposal(p.Key) {
		v, err := s.openPrivValue(p)
		if err != nil {
			return err
		}
		if slices.Contains(v.Affected, me) || strings.HasSuffix(p.Key, ":"+me) {
			return fmt.Errorf("%w: you cannot approve a change of your own account", auth.ErrForbidden)
		}
	}
	return nil
}

// related reports whether account a was created or promoted to a staff role by account b.
func (s *Server) related(ctx context.Context, a, b string) bool {
	createdBy, grantedBy, err := s.st.UserProvenance(ctx, a)
	if err != nil {
		return true // fail closed
	}
	return createdBy == b || slices.Contains(grantedBy, b)
}
