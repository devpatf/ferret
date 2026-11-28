package api

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/devpatf/ferret/internal/store"
)

func parseTimeParam(v string) (time.Time, error) {
	if v == "" {
		return time.Time{}, nil
	}
	if t, err := time.Parse(time.RFC3339Nano, v); err == nil {
		return t, nil
	}
	if t, err := time.Parse("2006-01-02", v); err == nil {
		return t, nil
	}
	return time.Time{}, badRequest("invalid time %q (RFC 3339 or YYYY-MM-DD)", v)
}

func (s *Server) auditEvents(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := AuditFilter{Actor: q.Get("actor"), Target: q.Get("target"), Session: q.Get("session"), Severity: q.Get("severity"),
		Outcome: q.Get("outcome"), Q: q.Get("q"), Cursor: q.Get("cursor")}
	for _, t := range q["type"] {
		for _, x := range strings.Split(t, ",") {
			if x = strings.TrimSpace(x); x != "" {
				f.Types = append(f.Types, x)
			}
		}
	}
	var err error
	if f.From, err = parseTimeParam(q.Get("from")); err != nil {
		s.fail(w, r, err)
		return
	}
	if f.To, err = parseTimeParam(q.Get("to")); err != nil {
		s.fail(w, r, err)
		return
	}
	f.Limit, _ = strconv.Atoi(q.Get("limit"))
	if f.Limit <= 0 || f.Limit > 1000 {
		f.Limit = 100
	}
	evs, next, err := s.o.Audit.Query(r.Context(), f)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": nonNil(evs), "next_cursor": next})
}

func (s *Server) auditEvent(w http.ResponseWriter, r *http.Request) {
	seq, err := strconv.ParseInt(chi.URLParam(r, "seq"), 10, 64)
	if err != nil || seq <= 0 {
		s.fail(w, r, store.ErrNotFound)
		return
	}
	ev, err := s.o.Audit.Get(r.Context(), seq)
	if err != nil || ev == nil {
		s.fail(w, r, store.ErrNotFound)
		return
	}
	out := map[string]any{"event": ev}
	// the first checkpoint at or after seq covers the event
	cursor := ""
	for page := 0; page < 20; page++ {
		cps, next, err := s.o.Audit.Checkpoints(r.Context(), cursor, 500)
		if err != nil {
			break
		}
		var best *Checkpoint
		for i := range cps {
			if cps[i].Seq >= seq && (best == nil || cps[i].Seq < best.Seq) {
				best = &cps[i]
			}
		}
		if best != nil {
			out["checkpoint"] = best
			break
		}
		if next == "" {
			break
		}
		cursor = next
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) auditExport(w http.ResponseWriter, r *http.Request) {
	var req struct {
		From              string `json:"from"`
		To                string `json:"to"`
		IncludeRecordings bool   `json:"include_recordings"`
	}
	if err := decodeOptional(r, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	from, err := parseTimeParam(req.From)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	to, err := parseTimeParam(req.To)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	name := fmt.Sprintf("ferret-audit-%s.tar", s.now().UTC().Format("20060102T150405Z"))
	w.Header().Set("Content-Type", "application/x-tar")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.Header().Set("Cache-Control", "no-store")
	longWrite(w)
	if err := s.o.Audit.Export(r.Context(), ExportOptions{From: from, To: to, IncludeRecordings: req.IncludeRecordings, RecordingsDir: s.cfg.Path("recordings")}, w); err != nil {
		s.log.Error("audit export failed", "err", err)
	}
}

func (s *Server) integrity(w http.ResponseWriter, r *http.Request) {
	st, err := s.o.Audit.Status(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) integrityVerify(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Full bool `json:"full"`
	}
	if err := decodeOptional(r, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	res, err := s.o.Audit.Verify(r.Context(), req.Full)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) checkpoints(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	cps, next, err := s.o.Audit.Checkpoints(r.Context(), r.URL.Query().Get("cursor"), limit)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, list[Checkpoint]{Items: nonNil(cps), NextCursor: next})
}
