package api

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/devpatf/ferret/internal/auth"
	"github.com/devpatf/ferret/internal/core"
	"github.com/devpatf/ferret/internal/policy"
	"github.com/devpatf/ferret/internal/store"
)

// MyTarget is one entry of /api/v1/my/targets.
type MyTarget struct {
	Target struct {
		ID          string            `json:"id"`
		Name        string            `json:"name"`
		Description string            `json:"description,omitempty"`
		Tags        map[string]string `json:"tags"`
	} `json:"target"`
	Logins      []string   `json:"logins"`
	Access      string     `json:"access"` // allowed | approval | mfa
	Policy      string     `json:"policy"`
	SSHCommand  string     `json:"ssh_command"`
	JumpCommand string     `json:"jump_command"`
	GrantUntil  *time.Time `json:"grant_until,omitempty"`
}

func (s *Server) sshCommand(login, target string) string {
	host, port := s.cfg.SSHHost(), ""
	if h, p, ok := strings.Cut(host, ":"); ok && !strings.Contains(p, ":") {
		host, port = h, p
	}
	if port != "" {
		return fmt.Sprintf("ssh -p %s -l %s@%s %s", port, login, target, host)
	}
	return fmt.Sprintf("ssh -l %s@%s %s", login, target, host)
}

func (s *Server) myTargets(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := pr(r).id
	ts, err := s.st.ListTargets(ctx)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	grants, _ := s.st.ListGrants(ctx, id.UserID, s.now())
	out := []MyTarget{}
	for _, t := range ts {
		if !t.Enabled {
			continue
		}
		logins, err := s.o.Policy.Logins(ctx, id, t)
		if err != nil || len(logins) == 0 {
			continue
		}
		probe := ""
		for _, l := range logins {
			if l != "*" && policy.ValidLogin(l) {
				probe = l
				break
			}
		}
		if probe == "" && policy.ValidLogin(id.UserName) {
			probe = id.UserName
		}
		if probe == "" {
			continue
		}
		d, err := s.o.Policy.Authorize(ctx, core.AccessQuery{Identity: id, Target: t, Login: probe, Action: core.ActionConnect, Time: s.now()})
		if err != nil {
			continue
		}
		mt := MyTarget{Logins: logins, Policy: d.Policy, SSHCommand: s.sshCommand(probe, t.Name), JumpCommand: fmt.Sprintf("ssh %s@%s%s", probe, t.Name, s.cfg.JumpSuffix)}
		switch {
		case d.Allowed:
			mt.Access = "allowed"
		case d.NeedsMFA:
			mt.Access = "mfa"
		case d.NeedsApproval != nil:
			mt.Access = "approval"
		default:
			continue
		}
		mt.Target.ID, mt.Target.Name, mt.Target.Description, mt.Target.Tags = t.ID, t.Name, t.Description, t.Tags
		for _, g := range grants {
			if g.TargetID == t.ID && (mt.GrantUntil == nil || g.ValidUntil.After(*mt.GrantUntil)) {
				until := g.ValidUntil
				mt.GrantUntil = &until
			}
		}
		out = append(out, mt)
	}
	writeJSON(w, http.StatusOK, paginate(r, out))
}

func (s *Server) myRequests(w http.ResponseWriter, r *http.Request) {
	rs, err := s.st.ListRequests(r.Context(), pr(r).id.UserID, r.URL.Query().Get("status"), 500)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, paginate(r, nonNil(rs)))
}

func (s *Server) createRequest(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Target   string        `json:"target"`
		Login    string        `json:"login"`
		Duration core.Duration `json:"duration"`
		Reason   string        `json:"reason"`
	}
	if err := decode(r, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	ar, err := s.o.JIT.Create(r.Context(), pr(r).id, req.Target, req.Login, req.Duration.D(), req.Reason)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, ar)
}

func (s *Server) cancelRequest(w http.ResponseWriter, r *http.Request) {
	ar, err := s.o.JIT.Cancel(r.Context(), pr(r).id, chi.URLParam(r, "id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, ar)
}

// ---------- approvals (SSH browser confirmation) ----------

func (s *Server) getApproval(w http.ResponseWriter, r *http.Request) {
	p := pr(r)
	v, err := s.o.Approvals.Lookup(r.Context(), chi.URLParam(r, "code"), p.sess, p.ip)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) approveApproval(w http.ResponseWriter, r *http.Request) {
	var req struct {
		WebAuthn *auth.Assertion `json:"webauthn"`
		// AcknowledgeSourceIP is the SSH source address the user confirmed (required when the
		// browser's address differs from it).
		AcknowledgeSourceIP string `json:"acknowledge_source_ip"`
	}
	if err := decodeOptional(r, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	p := pr(r)
	if err := s.o.Approvals.Approve(r.Context(), chi.URLParam(r, "code"), p.sess, p.ip, req.WebAuthn, req.AcknowledgeSourceIP); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) denyApproval(w http.ResponseWriter, r *http.Request) {
	p := pr(r)
	if err := s.o.Approvals.Deny(r.Context(), chi.URLParam(r, "code"), p.sess, p.ip); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ---------- requests & grants ----------

func (s *Server) listRequests(w http.ResponseWriter, r *http.Request) {
	rs, err := s.o.JIT.List(r.Context(), pr(r).id, r.URL.Query().Get("status"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, paginate(r, rs))
}

func (s *Server) decideRequest(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Decision string `json:"decision"`
		Comment  string `json:"comment"`
	}
	if err := decode(r, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	ar, err := s.o.JIT.Decide(r.Context(), pr(r).id, chi.URLParam(r, "id"), req.Decision, req.Comment)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, ar)
}

func (s *Server) listGrants(w http.ResponseWriter, r *http.Request) {
	id := pr(r).id
	userID := id.UserID
	if id.HasRole(core.RoleAdmin) || id.HasRole(core.RoleAuditor) {
		userID = r.URL.Query().Get("user_id")
	}
	var gs []*core.Grant
	var err error
	if r.URL.Query().Get("history") == "1" {
		gs, err = s.st.ListGrantsHistory(r.Context(), userID, 500)
	} else {
		gs, err = s.st.ListGrants(r.Context(), userID, s.now())
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, paginate(r, nonNil(gs)))
}

func (s *Server) revokeGrant(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Reason string `json:"reason"`
	}
	if err := decodeOptional(r, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	if err := s.o.JIT.RevokeGrant(r.Context(), pr(r).id, chi.URLParam(r, "id"), req.Reason); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ---------- tickets ----------

func (s *Server) listTickets(w http.ResponseWriter, r *http.Request) {
	ts, err := s.st.ListTickets(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, paginate(r, nonNil(ts)))
}

func (s *Server) createTicket(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Target   string        `json:"target"`
		Login    string        `json:"login"`
		Label    string        `json:"label"`
		ValidFor core.Duration `json:"valid_for"`
		Uses     int           `json:"uses"`
	}
	if err := decode(r, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	if req.Uses == 0 {
		req.Uses = 1
	}
	tk, secret, err := s.o.JIT.CreateTicket(r.Context(), pr(r).id, req.Target, req.Login, req.Label, req.ValidFor.D(), req.Uses)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"ticket": tk, "secret": secret})
}

func (s *Server) deleteTicket(w http.ResponseWriter, r *http.Request) {
	if err := s.o.JIT.DeleteTicket(r.Context(), pr(r).id, chi.URLParam(r, "id")); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

var _ = store.ErrNotFound
