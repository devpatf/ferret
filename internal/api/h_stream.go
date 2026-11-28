package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/devpatf/ferret/internal/audit"
	"github.com/devpatf/ferret/internal/core"
)

// sseEvents maps an audit event to the SSE events the caller may see (contracts §5).
func (s *Server) sseEvents(r *http.Request, id *core.Identity, ev audit.Event) []sseEvent {
	var out []sseEvent
	staff := isStaff(id)
	own := ev.Actor.ID == id.UserID
	switch ev.Type {
	case audit.TSessionStarted:
		if staff || own {
			out = append(out, sseEvent{"session.started", ev})
		}
	case audit.TSessionEnded, audit.TSessionTerminated:
		if staff || own {
			out = append(out, sseEvent{"session.ended", ev})
		}
	case audit.TRequestCreated, audit.TRequestDecided:
		if staff || own || s.canSeeRequest(r, id, ev) {
			name := "request.created"
			if ev.Type == audit.TRequestDecided {
				name = "request.decided"
			}
			out = append(out, sseEvent{name, ev})
		}
	case audit.TAuditVerify, audit.TAuditCheckpoint, audit.TAuditSinkLag, audit.TSealRotated, audit.TKeyRotated, audit.TAuditPruned:
		if staff {
			out = append(out, sseEvent{"integrity", ev})
		}
	}
	if id.HasRole(core.RoleAuditor) {
		out = append(out, sseEvent{"audit", ev})
	}
	return out
}

type sseEvent struct {
	name string
	data any
}

func (s *Server) canSeeRequest(r *http.Request, id *core.Identity, ev audit.Event) bool {
	rid, _ := ev.Data["request_id"].(string)
	if rid == "" {
		return false
	}
	req, err := s.st.GetRequest(r.Context(), rid)
	if err != nil {
		return false
	}
	return req.UserID == id.UserID || s.o.JIT.CanDecide(r.Context(), id, req)
}

// SSEPing is the keep-alive interval.
var SSEPing = 25 * time.Second

func (s *Server) events(w http.ResponseWriter, r *http.Request) {
	fl, ok := w.(http.Flusher)
	if !ok {
		writeErr(w, http.StatusInternalServerError, CodeInternal, "streaming unsupported")
		return
	}
	streaming(w)
	id := pr(r).id
	ch, cancel := s.o.Audit.Subscribe()
	defer cancel()
	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	fmt.Fprint(w, ": connected\n\n")
	fl.Flush()
	t := time.NewTicker(SSEPing)
	defer t.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-t.C:
			if _, err := fmt.Fprint(w, ": ping\n\n"); err != nil {
				return
			}
			fl.Flush()
		case ev, ok := <-ch:
			if !ok {
				return
			}
			for _, e := range s.sseEvents(r, id, ev) {
				b, err := json.Marshal(e.data)
				if err != nil {
					continue
				}
				if _, err := fmt.Fprintf(w, "event: %s\ndata: %s\n\n", e.name, b); err != nil {
					return
				}
			}
			fl.Flush()
		}
	}
}
