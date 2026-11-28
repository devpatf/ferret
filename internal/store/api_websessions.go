package store

import (
	"context"
	"database/sql"
	"strings"
	"time"
)

// WebSession is a browser login (table web_sessions). IDHash is the SHA-256 of the cookie value; the
// cookie itself is never stored.
type WebSession struct {
	IDHash      string
	UserID      string
	Identity    string // core.Identity JSON at login
	CSRF        string
	RefreshEnc  []byte // encrypted OIDC refresh token (secrets.Box)
	Provider    string // OIDC provider id, "" for local logins
	OIDCSID     string // OIDC "sid" claim (back-channel logout)
	CreatedAt   time.Time
	LastSeenAt  time.Time
	AuthTime    time.Time
	ExpiresAt   time.Time
	RefreshedAt *time.Time
	IP          string
	UserAgent   string
	Flags       []string
}

// HasFlag reports whether the session carries restriction flag f.
func (w *WebSession) HasFlag(f string) bool {
	for _, x := range w.Flags {
		if x == f {
			return true
		}
	}
	return false
}

const webSessionCols = `id_hash,user_id,identity,csrf,refresh_enc,provider,oidc_sid,created_at,last_seen_at,auth_time,expires_at,refreshed_at,ip,user_agent,flags`

func scanWebSession(r interface{ Scan(...any) error }) (*WebSession, error) {
	var w WebSession
	var created, seen, auth, exp, flags string
	var refreshed sql.NullString
	if err := r.Scan(&w.IDHash, &w.UserID, &w.Identity, &w.CSRF, &w.RefreshEnc, &w.Provider, &w.OIDCSID, &created, &seen, &auth, &exp, &refreshed, &w.IP, &w.UserAgent, &flags); err != nil {
		return nil, wrapErr(err)
	}
	w.CreatedAt, w.LastSeenAt, w.AuthTime, w.ExpiresAt = mustTime(created), mustTime(seen), mustTime(auth), mustTime(exp)
	w.RefreshedAt = scanNullTime(refreshed)
	if flags != "" {
		w.Flags = strings.Split(flags, ",")
	}
	return &w, nil
}

func (s *Store) CreateWebSession(ctx context.Context, w *WebSession) error {
	_, err := s.DB.ExecContext(ctx, `INSERT INTO web_sessions(`+webSessionCols+`) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		w.IDHash, w.UserID, w.Identity, w.CSRF, w.RefreshEnc, w.Provider, w.OIDCSID, FormatTime(w.CreatedAt), FormatTime(w.LastSeenAt),
		FormatTime(w.AuthTime), FormatTime(w.ExpiresAt), nullTime(w.RefreshedAt), w.IP, w.UserAgent, strings.Join(w.Flags, ","))
	return wrapErr(err)
}

func (s *Store) GetWebSession(ctx context.Context, idHash string) (*WebSession, error) {
	return scanWebSession(s.DB.QueryRowContext(ctx, `SELECT `+webSessionCols+` FROM web_sessions WHERE id_hash=?`, idHash))
}

// TouchWebSession records activity (idle tracking).
func (s *Store) TouchWebSession(ctx context.Context, idHash string, at time.Time) error {
	res, err := s.DB.ExecContext(ctx, `UPDATE web_sessions SET last_seen_at=? WHERE id_hash=?`, FormatTime(at), idHash)
	return affected(res, err)
}

// UpdateWebSessionAuth stores a fresh authentication (re-auth) on an existing session.
func (s *Store) UpdateWebSessionAuth(ctx context.Context, idHash string, authTime time.Time, identity string) error {
	res, err := s.DB.ExecContext(ctx, `UPDATE web_sessions SET auth_time=?, identity=? WHERE id_hash=?`, FormatTime(authTime), identity, idHash)
	return affected(res, err)
}

// UpdateWebSessionRefresh stores a new (encrypted) refresh token after a successful revalidation.
func (s *Store) UpdateWebSessionRefresh(ctx context.Context, idHash string, refreshEnc []byte, at time.Time) error {
	res, err := s.DB.ExecContext(ctx, `UPDATE web_sessions SET refresh_enc=?, refreshed_at=? WHERE id_hash=?`, refreshEnc, FormatTime(at), idHash)
	return affected(res, err)
}

func (s *Store) DeleteWebSession(ctx context.Context, idHash string) error {
	res, err := s.DB.ExecContext(ctx, `DELETE FROM web_sessions WHERE id_hash=?`, idHash)
	return affected(res, err)
}

// DeleteUserWebSessions logs a user out everywhere and returns the number of sessions removed.
func (s *Store) DeleteUserWebSessions(ctx context.Context, userID string) (int, error) {
	res, err := s.DB.ExecContext(ctx, `DELETE FROM web_sessions WHERE user_id=?`, userID)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}

// DeleteUserWebSessionsExcept logs a user out everywhere except the session keepHash.
func (s *Store) DeleteUserWebSessionsExcept(ctx context.Context, userID, keepHash string) (int, error) {
	res, err := s.DB.ExecContext(ctx, `DELETE FROM web_sessions WHERE user_id=? AND id_hash<>?`, userID, keepHash)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}

// DeleteWebSessionsByOIDC removes sessions of an OIDC provider by sid (if non-empty) or by user.
// Returns the user ids of the removed sessions.
func (s *Store) DeleteWebSessionsByOIDC(ctx context.Context, provider, sid, userID string) ([]string, error) {
	q := `DELETE FROM web_sessions WHERE provider=?`
	args := []any{provider}
	switch {
	case sid != "":
		q += ` AND oidc_sid=?`
		args = append(args, sid)
	case userID != "":
		q += ` AND user_id=?`
		args = append(args, userID)
	default:
		return nil, nil
	}
	return s.strings(ctx, q+` RETURNING user_id`, args...)
}

// RefreshableWebSessions returns OIDC sessions with a refresh token that were not revalidated since
// before.
func (s *Store) RefreshableWebSessions(ctx context.Context, before time.Time, limit int) ([]*WebSession, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+webSessionCols+` FROM web_sessions WHERE provider<>'' AND refresh_enc IS NOT NULL
		AND COALESCE(refreshed_at, created_at) < ? ORDER BY COALESCE(refreshed_at, created_at) LIMIT ?`, FormatTime(before), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*WebSession
	for rows.Next() {
		w, err := scanWebSession(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

// PruneWebSessions deletes sessions that expired or were idle since before idleBefore.
func (s *Store) PruneWebSessions(ctx context.Context, now, idleBefore time.Time) (int, error) {
	res, err := s.DB.ExecContext(ctx, `DELETE FROM web_sessions WHERE expires_at<=? OR last_seen_at<?`, FormatTime(now), FormatTime(idleBefore))
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}
