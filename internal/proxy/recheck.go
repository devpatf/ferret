package proxy

import (
	"context"
	"strings"

	"github.com/devpatf/ferret/internal/core"
)

// Params returns the parameters the session was started with (read-only copy).
func (s *Session) Params() Params { return s.p }

// Recheck re-evaluates whether the session may continue, using the current state of the identity
// (groups, roles, account status) and the target as reloaded by the caller. If access is no longer
// allowed the session is terminated and Recheck returns false with the reason.
//
// Callers: the server's revalidation loop (policy/user/target/grant changes and periodically).
func (s *Session) Recheck(ctx context.Context, id *core.Identity, t *core.Target) (bool, string) {
	reason := ""
	switch {
	case id == nil:
		reason = "account no longer active"
	case t == nil || !t.Enabled:
		reason = "target removed or disabled"
	default:
		dec, err := s.deps.Authorize(ctx, id, s.p.Ticket, t, s.p.Login, core.ActionConnect, "")
		if err != nil {
			if ctx.Err() != nil {
				return true, "" // shutting down; do not terminate on cancellation
			}
			reason = "policy evaluation failed"
		} else if !dec.Allowed {
			reason = "access revoked"
			if len(dec.Reasons) > 0 {
				reason += ": " + strings.Join(dec.Reasons, "; ")
			}
		}
	}
	if reason == "" {
		return true, ""
	}
	_ = s.Terminate(reason)
	return false, reason
}
