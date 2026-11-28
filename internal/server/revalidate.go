package server

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/devpatf/ferret/internal/audit"
	"github.com/devpatf/ferret/internal/ca"
	"github.com/devpatf/ferret/internal/core"
	"github.com/devpatf/ferret/internal/proxy"
	"github.com/devpatf/ferret/internal/sessions"
	"github.com/devpatf/ferret/internal/store"
)

// revalidator re-checks live sessions whenever something access-relevant changes (observed through
// the audit stream) and periodically, and terminates sessions that are no longer allowed.
type revalidator struct {
	store    *store.Store
	ca       *ca.Authority
	registry *sessions.Registry
	audit    *audit.Log
	logger   *slog.Logger
}

// Event types that can change the outcome of an access decision.
var revalidateOn = map[string]bool{
	audit.TPolicyChanged: true, audit.TUserChanged: true, audit.TRoleChanged: true, audit.TTargetChanged: true,
	audit.TGrantRevoked: true, audit.TGrantExpired: true, audit.TCertRevoked: true, audit.TConfigChanged: true,
	audit.TAuthLogout: true,
}

func (r *revalidator) run(ctx context.Context) error {
	events, cancel := r.audit.Subscribe()
	defer cancel()
	tick := time.NewTicker(30 * time.Second)
	defer tick.Stop()
	var debounce <-chan time.Time
	for {
		select {
		case <-ctx.Done():
			return nil
		case e, ok := <-events:
			if !ok {
				events, cancel = r.audit.Subscribe()
				continue
			}
			if revalidateOn[e.Type] && debounce == nil {
				debounce = time.After(500 * time.Millisecond)
			}
		case <-debounce:
			debounce = nil
			r.checkAll(ctx)
		case <-tick.C:
			r.checkAll(ctx)
		}
	}
}

func (r *revalidator) checkAll(ctx context.Context) {
	for _, ls := range r.registry.List() {
		ps, ok := ls.(*proxy.Session)
		if !ok {
			continue
		}
		p := ps.Params()
		id, ok := r.currentIdentity(ctx, p)
		if !ok {
			continue // transient error: try again next round
		}
		t, err := r.store.GetTarget(ctx, p.Target.ID)
		if err != nil {
			if !errors.Is(err, store.ErrNotFound) {
				continue
			}
			t = nil
		}
		if keep, reason := ps.Recheck(ctx, id, t); !keep {
			info := ps.Info()
			r.logger.Info("session terminated by revalidation", "session", info.ID, "user", info.UserName, "reason", reason)
			if _, err := r.audit.Emit(ctx, audit.Event{Type: audit.TSessionTerminated, Severity: audit.SevNotice, Actor: systemActor,
				Subject: &audit.Subject{Kind: "target", ID: info.TargetID, Name: info.TargetName, Login: info.Login},
				Session: info.ID, Outcome: audit.OutcomeSuccess, Data: map[string]any{"reason": reason, "user": info.UserName}}); err != nil {
				r.logger.Error("audit emit failed", "err", err)
			}
		}
	}
}

// currentIdentity rebuilds the session's identity from the current DB state. It returns (nil, true)
// if the principal is gone (disabled user, deleted/expired ticket, revoked certificate) and
// (_, false) on transient errors.
func (r *revalidator) currentIdentity(ctx context.Context, p proxy.Params) (*core.Identity, bool) {
	old := p.Identity
	if p.Ticket != nil {
		t, err := r.store.FindTicketByHash(ctx, p.Ticket.SecretHash)
		switch {
		case errors.Is(err, store.ErrNotFound):
			return nil, true
		case err != nil:
			return nil, false
		case !time.Now().Before(t.ValidUntil):
			return nil, true
		}
		return old, true
	}
	if old == nil {
		return nil, true
	}
	u, err := r.store.GetUser(ctx, old.UserID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, true
	} else if err != nil {
		return nil, false
	}
	if !u.Active() {
		return nil, true
	}
	if old.CertSerial != 0 && r.ca.Revoked(old.CertSerial) {
		return nil, true
	}
	id, err := r.store.IdentityFor(ctx, u, old.Method)
	if err != nil {
		return nil, false
	}
	id.ACR, id.AMR, id.SourceIP, id.AuthTime = old.ACR, old.AMR, old.SourceIP, old.AuthTime
	id.CertSerial, id.KeyFP, id.TicketID, id.TokenID, id.Scopes = old.CertSerial, old.KeyFP, old.TicketID, old.TokenID, old.Scopes
	return id, true
}
