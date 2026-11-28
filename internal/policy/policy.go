// Package policy evaluates access rules (spec §6): default deny, deny rules win, the highest-priority
// fully satisfied allow rule decides the permissions (no union across rules).
package policy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/devpatf/ferret/internal/core"
)

// Source provides policies and grants. *store.Store implements it.
type Source interface {
	ListPolicies(ctx context.Context) ([]*core.Policy, error)
	ActiveGrant(ctx context.Context, userID, targetID, login string, t time.Time) (*core.Grant, error)
}

// Any error from ActiveGrant other than a context error is treated as "no grant" (fail closed).

// DefaultExecOutput is captured when a rule does not configure recording.
const DefaultExecOutput = core.ByteSize(1 << 20)

// Engine implements core.Authorizer.
type Engine struct {
	Src Source
	Now func() time.Time
	// ReservedLogins are never produced by "$user" in allow rules (nil = DefaultReservedLogins), so
	// an IdP account named e.g. "root" does not get the root login through "$user". Explicit
	// logins in a rule are unaffected; deny rules still match "$user".
	ReservedLogins []string
}

// DefaultReservedLogins is the default for Engine.ReservedLogins.
var DefaultReservedLogins = []string{"root", "toor", "admin", "administrator"}

// userLogin returns the login "$user" stands for in allow rules ("" if the name is reserved).
func (e *Engine) userLogin(name string) string {
	reserved := e.ReservedLogins
	if reserved == nil {
		reserved = DefaultReservedLogins
	}
	for _, r := range reserved {
		if strings.EqualFold(r, name) {
			return ""
		}
	}
	return name
}

func New(src Source) *Engine { return &Engine{Src: src, Now: time.Now} }

var _ core.Authorizer = (*Engine)(nil)

// Authorize evaluates q. It never returns Allowed=true together with an error.
func (e *Engine) Authorize(ctx context.Context, q core.AccessQuery) (*core.Decision, error) {
	d := &core.Decision{}
	if q.Identity == nil || q.Target == nil {
		d.Reasons = []string{"no identity or target"}
		return d, nil
	}
	if q.Time.IsZero() {
		q.Time = e.Now()
	}
	if !q.Target.Enabled {
		d.Reasons = []string{fmt.Sprintf("target %s is disabled", q.Target.Name)}
		return d, nil
	}
	if q.Action == core.ActionX11 {
		d.Reasons = []string{"X11 forwarding is never allowed"}
		return d, nil
	}
	if q.Login == "" || !validLogin(q.Login) {
		d.Reasons = []string{"invalid login name"}
		return d, nil
	}
	if q.Identity.TicketID != "" {
		return d, errors.New("policy: ticket identities must be authorized with AuthorizeTicket")
	}

	pols, err := e.Src.ListPolicies(ctx)
	if err != nil {
		return d, fmt.Errorf("policy: load: %w", err)
	}
	sort.SliceStable(pols, func(i, j int) bool {
		if pols[i].Priority != pols[j].Priority {
			return pols[i].Priority > pols[j].Priority
		}
		return pols[i].Name < pols[j].Name
	})

	// 1. deny rules
	for _, p := range pols {
		if !p.Enabled || p.Effect != core.EffectDeny {
			continue
		}
		if !matchSubjects(p.Subjects, q.Identity) || !matchTarget(p.Targets, q.Target) || !matchLoginDeny(p.Logins, q.Login, q.Identity.UserName) {
			d.Trace = append(d.Trace, core.TraceStep{Policy: p.Name, Effect: p.Effect, Matched: false})
			continue
		}
		if failed := denyScopeFails(p, q); len(failed) > 0 {
			d.Trace = append(d.Trace, core.TraceStep{Policy: p.Name, Effect: p.Effect, Matched: false, Note: "deny scope not met: " + strings.Join(failed, ", ")})
			continue
		}
		d.Trace = append(d.Trace, core.TraceStep{Policy: p.Name, Effect: p.Effect, Matched: true, Note: "deny rule matched"})
		d.Policy = p.Name
		d.Reasons = []string{fmt.Sprintf("denied by rule %q", p.Name)}
		return d, nil
	}

	// 2. allow rules in priority order
	var needApproval *core.Policy
	var needMFA *core.Policy
	var reasons []string
	for _, p := range pols {
		if !p.Enabled || p.Effect != core.EffectAllow {
			continue
		}
		if !matchSubjects(p.Subjects, q.Identity) || !matchTarget(p.Targets, q.Target) || !matchLogin(p.Logins, q.Login, e.userLogin(q.Identity.UserName)) {
			d.Trace = append(d.Trace, core.TraceStep{Policy: p.Name, Effect: p.Effect, Matched: false})
			continue
		}
		step := core.TraceStep{Policy: p.Name, Effect: p.Effect, Matched: true}
		hard := hardConditionFailures(p.Conditions, q)
		if len(hard) > 0 {
			step.Failed = hard
			d.Trace = append(d.Trace, step)
			reasons = append(reasons, fmt.Sprintf("rule %q: %s", p.Name, strings.Join(hard, "; ")))
			continue
		}
		if !acrSatisfied(p.Conditions.RequireACR, q.Identity) {
			step.Failed = []string{"requires authentication level " + p.Conditions.RequireACR}
			d.Trace = append(d.Trace, step)
			if needMFA == nil {
				needMFA = p
			}
			reasons = append(reasons, fmt.Sprintf("rule %q: requires %s authentication", p.Name, p.Conditions.RequireACR))
			continue
		}
		var grantID string
		if p.Conditions.RequireApproval != nil {
			g, err := e.Src.ActiveGrant(ctx, q.Identity.UserID, q.Target.ID, q.Login, q.Time)
			if err != nil {
				if ctx.Err() != nil {
					return &core.Decision{Reasons: []string{"canceled"}}, ctx.Err()
				}
				step.Failed = []string{"requires an approved access request"}
				d.Trace = append(d.Trace, step)
				if needApproval == nil {
					needApproval = p
				}
				reasons = append(reasons, fmt.Sprintf("rule %q: requires approval", p.Name))
				continue
			}
			grantID = g.ID
		}
		// This rule decides.
		d.Trace = append(d.Trace, step)
		applyRule(d, p, q)
		d.GrantID = grantID
		if ok, why := actionPermitted(p.Permissions, q); ok {
			d.Allowed = true
		} else {
			d.Reasons = []string{fmt.Sprintf("rule %q does not permit %s", p.Name, why)}
		}
		return d, nil
	}

	switch {
	case needMFA != nil:
		d.Policy = needMFA.Name
		d.NeedsMFA = true
	case needApproval != nil:
		d.Policy = needApproval.Name
		d.NeedsApproval = needApproval.Conditions.RequireApproval
	}
	if len(reasons) == 0 {
		reasons = []string{fmt.Sprintf("no rule allows %s as %s on %s", q.Identity.UserName, q.Login, q.Target.Name)}
	}
	d.Reasons = reasons
	return d, nil
}

// AuthorizeTicket authorizes a ticket identity: only the ticket's target and login, interactive
// shell/exec/sftp, no forwarding, full recording. Deny rules targeting the target still apply.
func (e *Engine) AuthorizeTicket(ctx context.Context, q core.AccessQuery, t *core.Ticket) (*core.Decision, error) {
	d := &core.Decision{Policy: "ticket:" + t.ID}
	if q.Time.IsZero() {
		q.Time = e.Now()
	}
	switch {
	case q.Target == nil || !q.Target.Enabled:
		d.Reasons = []string{"target unavailable"}
	case q.Target.ID != t.TargetID || q.Login != t.Login:
		d.Reasons = []string{"ticket is not valid for this target or login"}
	case !q.Time.Before(t.ValidUntil):
		d.Reasons = []string{"ticket expired"}
	}
	if len(d.Reasons) > 0 {
		return d, nil
	}
	pols, err := e.Src.ListPolicies(ctx)
	if err != nil {
		return d, err
	}
	for _, p := range pols {
		if p.Enabled && p.Effect == core.EffectDeny && p.Subjects.Empty() && matchTarget(p.Targets, q.Target) && matchLoginDeny(p.Logins, q.Login, "") {
			d.Reasons = []string{fmt.Sprintf("denied by rule %q", p.Name)}
			return d, nil
		}
	}
	d.Permissions = core.Permissions{Shell: true, Exec: true, SFTP: true}
	d.Recording = core.RecordingSpec{Mode: core.RecordFull, CaptureExecOutput: DefaultExecOutput}
	d.MaxSession = time.Until(t.ValidUntil)
	if ok, why := actionPermitted(d.Permissions, q); ok {
		d.Allowed = true
	} else {
		d.Reasons = []string{"ticket does not permit " + why}
	}
	return d, nil
}

// Logins returns the concrete logins the identity may use on t (ordered by rule priority, then as
// listed). "*" in a rule is returned as "*".
func (e *Engine) Logins(ctx context.Context, id *core.Identity, t *core.Target) ([]string, error) {
	pols, err := e.Src.ListPolicies(ctx)
	if err != nil {
		return nil, err
	}
	sort.SliceStable(pols, func(i, j int) bool { return pols[i].Priority > pols[j].Priority })
	seen := map[string]bool{}
	var out []string
	for _, p := range pols {
		if !p.Enabled || p.Effect != core.EffectAllow || !matchSubjects(p.Subjects, id) || !matchTarget(p.Targets, t) {
			continue
		}
		for _, l := range p.Logins {
			if l == "$user" {
				if l = e.userLogin(id.UserName); l == "" {
					continue
				}
			}
			if !seen[l] {
				seen[l] = true
				out = append(out, l)
			}
		}
	}
	return out, nil
}

func applyRule(d *core.Decision, p *core.Policy, q core.AccessQuery) {
	d.Policy = p.Name
	d.Permissions = p.Permissions
	d.Recording = p.Recording
	if d.Recording.Mode == "" {
		d.Recording = core.RecordingSpec{Mode: core.RecordFull, CaptureExecOutput: DefaultExecOutput}
	}
	if d.Recording.Mode != core.RecordMetadata {
		d.Recording.Mode = core.RecordFull // anything unknown records fully
	}
	c := p.Conditions
	d.RequireConfirm = c.RequireConfirm
	d.RequireAuditDelivery = c.RequireAuditDelivery
	d.DisallowBrowserLogin = c.DisallowBrowserLogin
	d.MaxSession = c.MaxSession.D()
	d.IdleTimeout = c.IdleTimeout.D()
	// A session must not outlive the time window it was admitted in.
	if c.Time != nil {
		if end, ok := windowEnd(c.Time, q.Time); ok {
			left := end.Sub(q.Time)
			if d.MaxSession == 0 || left < d.MaxSession {
				d.MaxSession = left
			}
		}
	}
	if c.RequireApproval != nil && c.RequireApproval.MaxDuration > 0 && (d.MaxSession == 0 || c.RequireApproval.MaxDuration.D() < d.MaxSession) {
		d.MaxSession = c.RequireApproval.MaxDuration.D()
	}
}

func actionPermitted(p core.Permissions, q core.AccessQuery) (bool, string) {
	switch q.Action {
	case core.ActionConnect:
		if p.Shell || p.Exec || p.SFTP || len(p.LocalForward) > 0 || p.RemoteForward {
			return true, ""
		}
		return false, "any channel"
	case core.ActionShell:
		return p.Shell, "shell"
	case core.ActionExec:
		return p.Exec, "exec"
	case core.ActionSFTP:
		return p.SFTP, "sftp"
	case core.ActionRemoteForward:
		return p.RemoteForward, "remote forwarding"
	case core.ActionAgentForward:
		return p.AgentForward, "agent forwarding"
	case core.ActionLocalForward:
		for _, pat := range p.LocalForward {
			if matchForward(pat, q.ForwardDest) {
				return true, ""
			}
		}
		return false, "forwarding to " + q.ForwardDest
	}
	return false, string(q.Action)
}

func matchSubjects(s core.Subjects, id *core.Identity) bool {
	for _, u := range s.Users {
		if u == "*" || strings.EqualFold(u, id.UserName) {
			return true
		}
	}
	for _, g := range s.Groups {
		for _, ig := range id.Groups {
			if strings.EqualFold(g, ig) {
				return true
			}
		}
	}
	for _, r := range s.Roles {
		if id.HasRole(r) {
			return true
		}
	}
	return false
}

func matchTarget(sel core.TargetSelector, t *core.Target) bool {
	if len(sel.Names) == 0 && len(sel.Tags) == 0 {
		return false // an empty selector matches nothing (fail safe)
	}
	if len(sel.Names) > 0 {
		ok := false
		for _, n := range sel.Names {
			if n == "*" || strings.EqualFold(n, t.Name) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	for k, v := range sel.Tags {
		tv, has := t.Tags[k]
		if !has || (v != "*" && tv != v) {
			return false
		}
	}
	return true
}

func matchLogin(logins []string, login, user string) bool {
	for _, l := range logins {
		if l == "*" || l == login || (l == "$user" && user != "" && login == user) {
			return true
		}
	}
	return false
}

// Deny rules without logins apply to every login.
func matchLoginDeny(logins []string, login, user string) bool {
	return len(logins) == 0 || matchLogin(logins, login, user)
}

// denyScopeFails returns why a deny rule does NOT apply (time window / source / action scoping).
func denyScopeFails(p *core.Policy, q core.AccessQuery) []string {
	var out []string
	c := p.Conditions
	if c.Time != nil {
		if ok, _ := inWindows(c.Time, q.Time); !ok {
			out = append(out, "outside deny window")
		}
	}
	if len(c.SourceCIDRs) > 0 && !inCIDRs(c.SourceCIDRs, q.Identity.SourceIP) {
		out = append(out, "source not in deny networks")
	}
	// If the deny rule lists permissions, it only denies those actions.
	perm := p.Permissions
	if perm.Shell || perm.Exec || perm.SFTP || perm.RemoteForward || perm.AgentForward || len(perm.LocalForward) > 0 {
		if q.Action == core.ActionConnect {
			out = append(out, "deny is scoped to specific actions")
		} else if ok, _ := actionPermitted(perm, q); !ok {
			out = append(out, "action not in deny scope")
		}
	}
	return out
}

func hardConditionFailures(c core.Conditions, q core.AccessQuery) []string {
	var out []string
	if c.Time != nil {
		if ok, err := inWindows(c.Time, q.Time); err != nil {
			out = append(out, "invalid time window: "+err.Error())
		} else if !ok {
			out = append(out, "outside allowed time window")
		}
	}
	if len(c.SourceCIDRs) > 0 && !inCIDRs(c.SourceCIDRs, q.Identity.SourceIP) {
		out = append(out, fmt.Sprintf("source %s not in allowed networks", q.Identity.SourceIP))
	}
	return out
}

func acrSatisfied(req string, id *core.Identity) bool {
	switch req {
	case "":
		return true
	case "mfa":
		return id.MFA()
	case "hwk":
		if id.ACR == "hwk" {
			return true
		}
		for _, a := range id.AMR {
			if a == "hwk" || a == "webauthn" || a == "fido" {
				return true
			}
		}
		return false
	default:
		return id.ACR == req
	}
}

func inCIDRs(cidrs []string, ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	ip = ip.Unmap()
	for _, c := range cidrs {
		if p, err := netip.ParsePrefix(strings.TrimSpace(c)); err == nil && p.Contains(ip) {
			return true
		}
		if a, err := netip.ParseAddr(strings.TrimSpace(c)); err == nil && a.Unmap() == ip {
			return true
		}
	}
	return false
}

func matchForward(pattern, dest string) bool {
	ph, pp, err := net.SplitHostPort(pattern)
	if err != nil {
		return false
	}
	dh, dp, err := net.SplitHostPort(dest)
	if err != nil {
		return false
	}
	return (ph == "*" || strings.EqualFold(ph, dh)) && (pp == "*" || pp == dp)
}

// validLogin rejects logins that could confuse sshd or our username grammar.
func validLogin(l string) bool {
	if len(l) == 0 || len(l) > 64 {
		return false
	}
	for i, r := range l {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '_':
		case (r == '-' || r == '.') && i > 0:
		default:
			return false
		}
	}
	return true
}

// ValidLogin is exported for the SSH layer and API.
func ValidLogin(l string) bool { return validLogin(l) }

// ---------- time windows ----------

var dayNames = map[string]time.Weekday{"sun": 0, "mon": 1, "tue": 2, "wed": 3, "thu": 4, "fri": 5, "sat": 6}

type window struct {
	days       [7]bool
	start, end int // minutes since midnight; end may be <= start (wraps past midnight)
}

func parseWindow(s string) (window, error) {
	var w window
	fields := strings.Fields(s)
	if len(fields) != 2 {
		return w, fmt.Errorf("%q: expected \"<days> HH:MM-HH:MM\"", s)
	}
	if fields[0] == "*" {
		for i := range w.days {
			w.days[i] = true
		}
	} else {
		for _, part := range strings.Split(strings.ToLower(fields[0]), ",") {
			a, b, isRange := strings.Cut(part, "-")
			da, ok := dayNames[a]
			if !ok {
				return w, fmt.Errorf("%q: unknown day %q", s, a)
			}
			if !isRange {
				w.days[da] = true
				continue
			}
			db, ok := dayNames[b]
			if !ok {
				return w, fmt.Errorf("%q: unknown day %q", s, b)
			}
			for d := da; ; d = (d + 1) % 7 {
				w.days[d] = true
				if d == db {
					break
				}
			}
		}
	}
	a, b, ok := strings.Cut(fields[1], "-")
	if !ok {
		return w, fmt.Errorf("%q: expected HH:MM-HH:MM", s)
	}
	var err error
	if w.start, err = parseHM(a); err != nil {
		return w, err
	}
	if w.end, err = parseHM(b); err != nil {
		return w, err
	}
	return w, nil
}

func parseHM(s string) (int, error) {
	h, m, ok := strings.Cut(s, ":")
	if !ok {
		return 0, fmt.Errorf("invalid time %q", s)
	}
	hh, err1 := strconv.Atoi(h)
	mm, err2 := strconv.Atoi(m)
	if err1 != nil || err2 != nil || hh < 0 || hh > 24 || mm < 0 || mm > 59 || (hh == 24 && mm != 0) {
		return 0, fmt.Errorf("invalid time %q", s)
	}
	return hh*60 + mm, nil
}

func loadTZ(tw *core.TimeWindows) (*time.Location, error) {
	if tw.TZ == "" {
		return time.UTC, nil
	}
	return time.LoadLocation(tw.TZ)
}

// inWindows reports whether t falls in any window.
func inWindows(tw *core.TimeWindows, t time.Time) (bool, error) {
	_, ok, err := activeWindowEnd(tw, t)
	return ok, err
}

func windowEnd(tw *core.TimeWindows, t time.Time) (time.Time, bool) {
	end, ok, err := activeWindowEnd(tw, t)
	return end, ok && err == nil
}

// activeWindowEnd returns the end of the latest-ending window containing t.
func activeWindowEnd(tw *core.TimeWindows, t time.Time) (time.Time, bool, error) {
	loc, err := loadTZ(tw)
	if err != nil {
		return time.Time{}, false, err
	}
	lt := t.In(loc)
	mins := lt.Hour()*60 + lt.Minute()
	day := lt.Weekday()
	midnight := time.Date(lt.Year(), lt.Month(), lt.Day(), 0, 0, 0, 0, loc)
	var best time.Time
	found := false
	for _, s := range tw.Windows {
		w, err := parseWindow(s)
		if err != nil {
			return time.Time{}, false, err
		}
		var end time.Time
		switch {
		case w.end > w.start: // same-day window
			if w.days[day] && mins >= w.start && mins < w.end {
				end = midnight.Add(time.Duration(w.end) * time.Minute)
			}
		default: // wraps past midnight, belongs to its start day
			if w.days[day] && mins >= w.start {
				end = midnight.AddDate(0, 0, 1).Add(time.Duration(w.end) * time.Minute)
			} else if w.days[(day+6)%7] && mins < w.end {
				end = midnight.Add(time.Duration(w.end) * time.Minute)
			}
		}
		if !end.IsZero() && (!found || end.After(best)) {
			best, found = end, true
		}
	}
	return best, found, nil
}

// Validate checks a policy for structural errors before it is stored.
func Validate(p *core.Policy) error {
	var errs []string
	if strings.TrimSpace(p.Name) == "" {
		errs = append(errs, "name is required")
	}
	if p.Effect != core.EffectAllow && p.Effect != core.EffectDeny {
		errs = append(errs, "effect must be allow or deny")
	}
	if p.Subjects.Empty() && p.Effect == core.EffectAllow {
		errs = append(errs, "subjects must not be empty")
	}
	if len(p.Targets.Names) == 0 && len(p.Targets.Tags) == 0 {
		errs = append(errs, "targets must select by names or tags")
	}
	if p.Effect == core.EffectAllow && len(p.Logins) == 0 {
		errs = append(errs, "logins must not be empty")
	}
	for _, l := range p.Logins {
		if l != "*" && l != "$user" && !validLogin(l) {
			errs = append(errs, fmt.Sprintf("invalid login %q", l))
		}
	}
	for _, f := range p.Permissions.LocalForward {
		if _, _, err := net.SplitHostPort(f); err != nil {
			errs = append(errs, fmt.Sprintf("invalid local_forward %q (host:port)", f))
		}
	}
	c := p.Conditions
	if c.Time != nil {
		if _, err := loadTZ(c.Time); err != nil {
			errs = append(errs, "invalid tz: "+err.Error())
		}
		if len(c.Time.Windows) == 0 {
			errs = append(errs, "time.windows must not be empty")
		}
		for _, w := range c.Time.Windows {
			if _, err := parseWindow(w); err != nil {
				errs = append(errs, err.Error())
			}
		}
	}
	for _, cidr := range c.SourceCIDRs {
		cidr = strings.TrimSpace(cidr)
		if _, err := netip.ParsePrefix(cidr); err != nil {
			if _, err2 := netip.ParseAddr(cidr); err2 != nil {
				errs = append(errs, fmt.Sprintf("invalid source cidr %q", cidr))
			}
		}
	}
	if c.RequireApproval != nil {
		if c.RequireApproval.Approvers.Empty() {
			errs = append(errs, "require_approval.approvers must not be empty")
		}
		if c.RequireApproval.MaxDuration <= 0 {
			errs = append(errs, "require_approval.max_duration must be > 0")
		}
		if c.RequireApproval.Count < 0 || c.RequireApproval.Count > 5 {
			errs = append(errs, "require_approval.count must be 0..5")
		}
	}
	if p.Recording.Mode != "" && p.Recording.Mode != core.RecordFull && p.Recording.Mode != core.RecordMetadata {
		errs = append(errs, "recording.mode must be full or metadata")
	}
	if len(errs) > 0 {
		return fmt.Errorf("invalid policy: %s", strings.Join(errs, "; "))
	}
	return nil
}
