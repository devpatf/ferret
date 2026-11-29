package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/coder/websocket"
	"github.com/go-chi/chi/v5"

	"github.com/devpatf/ferret/internal/audit"
	"github.com/devpatf/ferret/internal/core"
	"github.com/devpatf/ferret/internal/policy"
	"github.com/devpatf/ferret/internal/store"
)

// SessionView is a session plus its live state.
type SessionView struct {
	core.Session
	Live bool `json:"live"`
}

func isStaff(id *core.Identity) bool {
	return id.HasRole(core.RoleAdmin) || id.HasRole(core.RoleAuditor)
}

// canViewRecordings: auditors always, admins only with security.admins_view_recordings.
func (s *Server) canViewRecordings(r *http.Request, id *core.Identity) bool {
	if id.HasRole(core.RoleAuditor) {
		return true
	}
	return id.HasRole(core.RoleAdmin) && s.o.Auth.BoolSetting(r.Context(), "security.admins_view_recordings", false)
}

func (s *Server) isLive(id string) bool {
	if s.o.Registry == nil {
		return false
	}
	_, ok := s.o.Registry.Get(id)
	return ok
}

func (s *Server) listSessions(w http.ResponseWriter, r *http.Request) {
	id := pr(r).id
	q := r.URL.Query()
	f := store.SessionFilter{Target: q.Get("target")}
	if isStaff(id) {
		if u := q.Get("user"); u != "" {
			if usr, err := s.st.GetUserByName(r.Context(), u); err == nil {
				f.UserID = usr.ID
			} else {
				f.UserID = u
			}
		}
	} else {
		f.UserID = id.UserID
	}
	switch q.Get("active") {
	case "true", "1":
		b := true
		f.Active = &b
	case "false", "0":
		b := false
		f.Active = &b
	}
	f.Limit, _ = strconv.Atoi(q.Get("limit"))
	if f.Limit <= 0 || f.Limit > 500 {
		f.Limit = 100
	}
	if c := q.Get("cursor"); c != "" {
		if b, err := base64.RawURLEncoding.DecodeString(c); err == nil {
			f.Before, _ = store.ParseTime(string(b))
		}
	}
	ss, err := s.st.ListSessions(r.Context(), f)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := list[SessionView]{Items: []SessionView{}}
	for _, x := range ss {
		out.Items = append(out.Items, SessionView{Session: *x, Live: x.EndedAt == nil && s.isLive(x.ID)})
	}
	if len(ss) == f.Limit {
		out.NextCursor = base64.RawURLEncoding.EncodeToString([]byte(store.FormatTime(ss[len(ss)-1].StartedAt)))
	}
	writeJSON(w, http.StatusOK, out)
}

// session loads a session the caller may see (users: own only; otherwise 404).
func (s *Server) session(r *http.Request) (*core.Session, error) {
	x, err := s.st.GetSession(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		return nil, store.ErrNotFound
	}
	id := pr(r).id
	if !isStaff(id) && x.UserID != id.UserID {
		return nil, store.ErrNotFound
	}
	return x, nil
}

func (s *Server) getSession(w http.ResponseWriter, r *http.Request) {
	x, err := s.session(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	canView := s.canViewRecordings(r, pr(r).id)
	// can_view_recording also covers watching a live session, so the UI can explain instead of showing an empty screen
	out := map[string]any{"session": x, "live": x.EndedAt == nil && s.isLive(x.ID), "can_view_recording": canView}
	if x.RecordingID != "" && s.o.Recordings != nil && canView {
		if info, err := s.o.Recordings.Info(r.Context(), x.RecordingID); err == nil {
			out["recording"] = info
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) terminateSession(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Reason string `json:"reason"`
	}
	if err := decode(r, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	req.Reason = strings.TrimSpace(req.Reason)
	if req.Reason == "" {
		s.fail(w, r, badRequest("a reason is required"))
		return
	}
	id := chi.URLParam(r, "id")
	if s.o.Registry == nil {
		s.fail(w, r, store.ErrNotFound)
		return
	}
	ls, ok := s.o.Registry.Get(id)
	if !ok {
		s.fail(w, r, store.ErrNotFound)
		return
	}
	info := ls.Info()
	if err := s.emit(r, audit.Event{Type: audit.TSessionTerminated, Severity: audit.SevNotice, Session: id,
		Subject: &audit.Subject{Kind: "session", ID: id, Name: info.TargetName, Login: info.Login},
		Data:    map[string]any{"reason": truncate(req.Reason, 500), "user": info.UserName}}); err != nil {
		s.fail(w, r, err)
		return
	}
	if err := ls.Terminate("Terminated by " + pr(r).id.UserName + ": " + truncate(req.Reason, 500)); err != nil {
		s.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) recordingFor(w http.ResponseWriter, r *http.Request) (*core.Session, bool) {
	if s.o.Recordings == nil {
		writeErr(w, http.StatusServiceUnavailable, CodeInternal, "recordings unavailable")
		return nil, false
	}
	if !s.canViewRecordings(r, pr(r).id) {
		writeErr(w, http.StatusForbidden, CodeForbidden, "viewing recordings is not permitted for your role")
		return nil, false
	}
	x, err := s.session(r)
	if err != nil || x.RecordingID == "" {
		s.fail(w, r, store.ErrNotFound)
		return nil, false
	}
	return x, true
}

func (s *Server) recording(w http.ResponseWriter, r *http.Request) {
	x, ok := s.recordingFor(w, r)
	if !ok {
		return
	}
	if err := s.emit(r, audit.Event{Type: audit.TRecViewed, Session: x.ID, Subject: &audit.Subject{Kind: "recording", ID: x.RecordingID, Name: x.TargetName, Login: x.Login},
		Data: map[string]any{"session_user": x.UserName}}); err != nil {
		s.fail(w, r, err)
		return
	}
	rc, err := s.o.Recordings.Open(r.Context(), x.RecordingID)
	if err != nil {
		s.fail(w, r, store.ErrNotFound)
		return
	}
	defer rc.Close()
	w.Header().Set("Content-Type", "application/x-asciicast")
	w.Header().Set("Cache-Control", "no-store")
	longWrite(w)
	_, _ = io.Copy(w, rc)
}

func (s *Server) recordingEvents(w http.ResponseWriter, r *http.Request) {
	x, ok := s.recordingFor(w, r)
	if !ok {
		return
	}
	rc, err := s.o.Recordings.Events(r.Context(), x.RecordingID)
	if err != nil {
		s.fail(w, r, store.ErrNotFound)
		return
	}
	defer rc.Close()
	w.Header().Set("Content-Type", "application/x-ndjson")
	w.Header().Set("Cache-Control", "no-store")
	longWrite(w)
	_, _ = io.Copy(w, rc)
}

func (s *Server) recordingVerify(w http.ResponseWriter, r *http.Request) {
	x, ok := s.recordingFor(w, r)
	if !ok {
		return
	}
	res, err := s.o.Recordings.Verify(r.Context(), x.RecordingID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) searchRecordings(w http.ResponseWriter, r *http.Request) {
	if s.o.Recordings == nil {
		writeErr(w, http.StatusServiceUnavailable, CodeInternal, "recordings unavailable")
		return
	}
	if !s.canViewRecordings(r, pr(r).id) {
		writeErr(w, http.StatusForbidden, CodeForbidden, "viewing recordings is not permitted for your role")
		return
	}
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	if q == "" || len(q) > 200 {
		s.fail(w, r, badRequest("q is required (max 200 characters)"))
		return
	}
	if err := s.emit(r, audit.Event{Type: audit.TRecViewed, Subject: &audit.Subject{Kind: "recording"}, Data: map[string]any{"action": "search", "query": q}}); err != nil {
		s.fail(w, r, err)
		return
	}
	hits, err := s.o.Recordings.Search(r.Context(), q, 200)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, paginate(r, nonNil(hits)))
}

// ---------- WebSockets ----------

// wsOriginOK enforces a same-origin WebSocket handshake (cookies are sent cross-site for WS).
func (s *Server) wsOriginOK(w http.ResponseWriter, r *http.Request) bool {
	if o := r.Header.Get("Origin"); o == "" || !strings.EqualFold(o, s.origin) {
		writeErr(w, http.StatusForbidden, CodeForbidden, "invalid origin")
		return false
	}
	return true
}

func (s *Server) acceptWS(w http.ResponseWriter, r *http.Request) (*websocket.Conn, bool) {
	if !s.wsOriginOK(w, r) {
		return nil, false
	}
	streaming(w) // before the hijack: the connection keeps the deadlines
	c, err := websocket.Accept(w, r, &websocket.AcceptOptions{OriginPatterns: []string{s.host}})
	if err != nil {
		return nil, false
	}
	c.SetReadLimit(64 << 10)
	return c, true
}

func (s *Server) liveSession(w http.ResponseWriter, r *http.Request) {
	id := pr(r).id
	if !s.canViewRecordings(r, id) {
		writeErr(w, http.StatusForbidden, CodeForbidden, "watching sessions is not permitted for your role")
		return
	}
	if !s.wsOriginOK(w, r) {
		return
	}
	sid := chi.URLParam(r, "id")
	if s.o.Registry == nil {
		s.fail(w, r, store.ErrNotFound)
		return
	}
	ls, ok := s.o.Registry.Get(sid)
	if !ok {
		s.fail(w, r, store.ErrNotFound)
		return
	}
	info := ls.Info()
	if err := s.emit(r, audit.Event{Type: audit.TSessionWatched, Session: sid, Subject: &audit.Subject{Kind: "session", ID: sid, Name: info.TargetName, Login: info.Login},
		Data: map[string]any{"session_user": info.UserName}}); err != nil {
		s.fail(w, r, err)
		return
	}
	c, ok := s.acceptWS(w, r)
	if !ok {
		return
	}
	defer c.CloseNow()
	ctx := c.CloseRead(r.Context())
	out, cancel := ls.Subscribe()
	defer cancel()
	for {
		select {
		case <-ctx.Done():
			return
		case b, ok := <-out:
			if !ok {
				_ = c.Close(websocket.StatusNormalClosure, "session ended")
				return
			}
			wctx, wc := context.WithTimeout(ctx, 10*time.Second)
			err := c.Write(wctx, websocket.MessageBinary, b)
			wc()
			if err != nil {
				return
			}
		}
	}
}

func (s *Server) terminal(w http.ResponseWriter, r *http.Request) {
	if s.o.Terminals == nil {
		writeErr(w, http.StatusServiceUnavailable, CodeInternal, "web terminal unavailable")
		return
	}
	q := r.URL.Query()
	target, login := q.Get("target"), q.Get("login")
	cols, _ := strconv.Atoi(q.Get("cols"))
	rows, _ := strconv.Atoi(q.Get("rows"))
	if target == "" || !policy.ValidLogin(login) {
		s.fail(w, r, badRequest("target and a valid login are required"))
		return
	}
	cols, rows = clamp(cols, 20, 500, 80), clamp(rows, 5, 300, 24)
	c, ok := s.acceptWS(w, r)
	if !ok {
		return
	}
	defer c.CloseNow()
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	id := *pr(r).id
	id.SourceIP = pr(r).ip
	term, err := s.o.Terminals.OpenTerminal(ctx, &id, target, login, cols, rows)
	if err != nil {
		msg, _ := json.Marshal(map[string]string{"type": "exit", "reason": err.Error()})
		_ = c.Write(ctx, websocket.MessageText, msg)
		_ = c.Close(websocket.StatusPolicyViolation, "connection refused")
		return
	}
	defer term.Close()
	hello, _ := json.Marshal(map[string]string{"type": "session", "id": term.SessionID()})
	if err := c.Write(ctx, websocket.MessageText, hello); err != nil {
		return
	}
	// terminal → browser
	go func() {
		defer cancel()
		buf := make([]byte, 32<<10)
		for {
			n, err := term.Read(buf)
			if n > 0 {
				if werr := c.Write(ctx, websocket.MessageBinary, buf[:n]); werr != nil {
					return
				}
			}
			if err != nil {
				reason := "session closed"
				if err != io.EOF {
					reason = err.Error()
				}
				msg, _ := json.Marshal(map[string]string{"type": "exit", "reason": reason})
				_ = c.Write(ctx, websocket.MessageText, msg)
				_ = c.Close(websocket.StatusNormalClosure, "")
				return
			}
		}
	}()
	// browser → terminal
	for {
		typ, data, err := c.Read(ctx)
		if err != nil {
			return
		}
		switch typ {
		case websocket.MessageBinary:
			if _, err := term.Write(data); err != nil {
				return
			}
		case websocket.MessageText:
			var m struct {
				Type       string `json:"type"`
				Cols, Rows int
			}
			if json.Unmarshal(data, &m) == nil && m.Type == "resize" {
				_ = term.Resize(clamp(m.Cols, 20, 500, cols), clamp(m.Rows, 5, 300, rows))
			}
		}
	}
}

func clamp(v, lo, hi, def int) int {
	if v == 0 {
		return def
	}
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}
