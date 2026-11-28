package api

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"

	"github.com/devpatf/ferret/internal/auth"
	"github.com/devpatf/ferret/internal/jit"
	"github.com/devpatf/ferret/internal/store"
)

// Error codes (contracts §5).
const (
	CodeBadRequest   = "bad_request"
	CodeUnauthorized = "unauthorized"
	CodeForbidden    = "forbidden"
	CodeNotFound     = "not_found"
	CodeConflict     = "conflict"
	CodeReauth       = "reauth_required"
	CodeMFARequired  = "mfa_required"
	CodeRateLimited  = "rate_limited"
	CodePendingDual  = "pending_dual_control"
	CodeInternal     = "internal"
)

// MaxBody is the default request body limit.
const MaxBody = 1 << 20

type apiError struct {
	Error struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if v != nil {
		_ = json.NewEncoder(w).Encode(v)
	}
}

func writeErr(w http.ResponseWriter, status int, code, msg string) {
	var e apiError
	e.Error.Code, e.Error.Message = code, msg
	writeJSON(w, status, e)
}

// fail maps service errors to HTTP errors without leaking internals.
func (s *Server) fail(w http.ResponseWriter, r *http.Request, err error) {
	msg := err.Error()
	switch {
	case errors.Is(err, auth.ErrRateLimited):
		writeErr(w, http.StatusTooManyRequests, CodeRateLimited, "too many requests")
	case errors.Is(err, auth.ErrLocked):
		writeErr(w, http.StatusTooManyRequests, CodeRateLimited, auth.ErrLocked.Error())
	case errors.Is(err, auth.ErrInvalidCredentials):
		writeErr(w, http.StatusUnauthorized, CodeUnauthorized, msg)
	case errors.Is(err, auth.ErrSessionInvalid):
		writeErr(w, http.StatusUnauthorized, CodeUnauthorized, "not logged in")
	case errors.Is(err, auth.ErrReauthRequired):
		writeErr(w, http.StatusForbidden, CodeReauth, msg)
	case errors.Is(err, auth.ErrUseSSO):
		writeErr(w, http.StatusBadRequest, CodeBadRequest, msg)
	case errors.Is(err, auth.ErrForbidden), errors.Is(err, jit.ErrForbidden):
		writeErr(w, http.StatusForbidden, CodeForbidden, msg)
	case errors.Is(err, auth.ErrNotFound), errors.Is(err, jit.ErrNotFound), errors.Is(err, store.ErrNotFound):
		writeErr(w, http.StatusNotFound, CodeNotFound, "not found")
	case errors.Is(err, auth.ErrConflict), errors.Is(err, jit.ErrConflict):
		writeErr(w, http.StatusConflict, CodeConflict, msg)
	case errors.Is(err, store.ErrConflict):
		writeErr(w, http.StatusConflict, CodeConflict, "already exists")
	case errors.Is(err, auth.ErrBadRequest), errors.Is(err, jit.ErrBadRequest), errors.Is(err, errBadRequest):
		writeErr(w, http.StatusBadRequest, CodeBadRequest, msg)
	default:
		s.log.Error("api error", "path", r.URL.Path, "err", err)
		writeErr(w, http.StatusInternalServerError, CodeInternal, "internal error")
	}
}

var errBadRequest = errors.New("bad request")

func badRequest(format string, a ...any) error {
	return fmt.Errorf("%w: %s", errBadRequest, fmt.Sprintf(format, a...))
}

// decode reads a JSON body (limited, must be application/json).
func decode(r *http.Request, v any) error {
	if r.Body == nil || r.ContentLength == 0 && r.Header.Get("Transfer-Encoding") == "" {
		return badRequest("request body required")
	}
	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "application/json" {
		return badRequest("content type must be application/json")
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, MaxBody))
	if err := dec.Decode(v); err != nil {
		return badRequest("invalid JSON: %v", sanitizeJSONErr(err))
	}
	return nil
}

// decodeOptional accepts an empty body.
func decodeOptional(r *http.Request, v any) error {
	if r.ContentLength == 0 {
		return nil
	}
	return decode(r, v)
}

func sanitizeJSONErr(err error) string {
	s := err.Error()
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

// list is the paginated list envelope.
type list[T any] struct {
	Items      []T    `json:"items"`
	NextCursor string `json:"next_cursor"`
}

// paginate slices items by an opaque offset cursor.
func paginate[T any](r *http.Request, items []T) list[T] {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	off := 0
	if c := r.URL.Query().Get("cursor"); c != "" {
		if b, err := base64.RawURLEncoding.DecodeString(c); err == nil {
			off, _ = strconv.Atoi(strings.TrimPrefix(string(b), "o:"))
		}
	}
	if off < 0 || off > len(items) {
		off = len(items)
	}
	end := off + limit
	next := ""
	if end < len(items) {
		next = base64.RawURLEncoding.EncodeToString([]byte("o:" + strconv.Itoa(end)))
	} else {
		end = len(items)
	}
	out := items[off:end]
	if out == nil {
		out = []T{}
	}
	return list[T]{Items: out, NextCursor: next}
}

// clientIP returns the real client address. X-Forwarded-For is honoured only if the direct peer is
// a trusted proxy; then the right-most address that is not itself a trusted proxy is used.
func clientIP(r *http.Request, trusted []netip.Prefix) netip.Addr {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	peer, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}
	}
	peer = peer.Unmap()
	if !inPrefixes(peer, trusted) {
		return peer
	}
	xff := r.Header.Values("X-Forwarded-For")
	var hops []string
	for _, h := range xff {
		for _, p := range strings.Split(h, ",") {
			if p = strings.TrimSpace(p); p != "" {
				hops = append(hops, p)
			}
		}
	}
	for i := len(hops) - 1; i >= 0; i-- {
		a, err := netip.ParseAddr(hops[i])
		if err != nil {
			return peer
		}
		a = a.Unmap()
		if !inPrefixes(a, trusted) {
			return a
		}
	}
	return peer
}

func inPrefixes(a netip.Addr, ps []netip.Prefix) bool {
	for _, p := range ps {
		if p.Contains(a) {
			return true
		}
	}
	return false
}
