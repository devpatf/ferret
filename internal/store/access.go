package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"

	"github.com/devpatf/ferret/internal/core"
	"github.com/devpatf/ferret/internal/ids"
)

// ---------- grants ----------

const grantCols = `id,user_id,target_id,login,valid_from,valid_until,source,request_id,revoked_at`

func scanGrant(r interface{ Scan(...any) error }) (*core.Grant, error) {
	var g core.Grant
	var vf, vu string
	var rev sql.NullString
	if err := r.Scan(&g.ID, &g.UserID, &g.TargetID, &g.Login, &vf, &vu, &g.Source, &g.RequestID, &rev); err != nil {
		return nil, wrapErr(err)
	}
	g.ValidFrom, g.ValidUntil, g.RevokedAt = mustTime(vf), mustTime(vu), scanNullTime(rev)
	return &g, nil
}

func (s *Store) CreateGrant(ctx context.Context, g *core.Grant) error {
	if g.ID == "" {
		g.ID = ids.New(ids.Grant)
	}
	_, err := s.DB.ExecContext(ctx, `INSERT INTO grants(`+grantCols+`) VALUES(?,?,?,?,?,?,?,?,?)`,
		g.ID, g.UserID, g.TargetID, g.Login, FormatTime(g.ValidFrom), FormatTime(g.ValidUntil), g.Source, g.RequestID, nullTime(g.RevokedAt))
	return wrapErr(err)
}

// ActiveGrant returns an active grant for user/target/login at time t, or ErrNotFound.
func (s *Store) ActiveGrant(ctx context.Context, userID, targetID, login string, t time.Time) (*core.Grant, error) {
	ts := FormatTime(t)
	return scanGrant(s.DB.QueryRowContext(ctx, `SELECT `+grantCols+` FROM grants WHERE user_id=? AND target_id=? AND login=?
		AND revoked_at IS NULL AND valid_from<=? AND valid_until>? ORDER BY valid_until DESC LIMIT 1`, userID, targetID, login, ts, ts))
}

func (s *Store) GetGrant(ctx context.Context, id string) (*core.Grant, error) {
	return scanGrant(s.DB.QueryRowContext(ctx, `SELECT `+grantCols+` FROM grants WHERE id=?`, id))
}

func (s *Store) RevokeGrant(ctx context.Context, id string) error {
	res, err := s.DB.ExecContext(ctx, `UPDATE grants SET revoked_at=? WHERE id=? AND revoked_at IS NULL`, FormatTime(time.Now()), id)
	return affected(res, err)
}

// ListGrants returns grants of a user (all users if userID is empty) that are still valid at t.
func (s *Store) ListGrants(ctx context.Context, userID string, t time.Time) ([]*core.Grant, error) {
	q := `SELECT ` + grantCols + ` FROM grants WHERE revoked_at IS NULL AND valid_until>?`
	args := []any{FormatTime(t)}
	if userID != "" {
		q += ` AND user_id=?`
		args = append(args, userID)
	}
	rows, err := s.DB.QueryContext(ctx, q+` ORDER BY valid_until`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*core.Grant
	for rows.Next() {
		g, err := scanGrant(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// ExpiredGrantsSince returns grants whose validity ended in (since, until] (for grant.expired events).
func (s *Store) ExpiredGrantsSince(ctx context.Context, since, until time.Time) ([]*core.Grant, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+grantCols+` FROM grants WHERE revoked_at IS NULL AND valid_until>? AND valid_until<=?`, FormatTime(since), FormatTime(until))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*core.Grant
	for rows.Next() {
		g, err := scanGrant(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// ---------- access requests ----------

const reqCols = `r.id,r.user_id,u.name,r.target_id,t.name,r.login,r.reason,r.duration_s,r.policy,r.status,r.approvals,r.required,r.created_at,r.decided_at,r.grant_id`
const reqFrom = ` FROM access_requests r JOIN users u ON u.id=r.user_id JOIN targets t ON t.id=r.target_id`

func scanRequest(r interface{ Scan(...any) error }) (*core.AccessRequest, error) {
	var a core.AccessRequest
	var dur int64
	var approvals, created string
	var decided sql.NullString
	if err := r.Scan(&a.ID, &a.UserID, &a.UserName, &a.TargetID, &a.TargetName, &a.Login, &a.Reason, &dur, &a.Policy, &a.Status, &approvals, &a.Required, &created, &decided, &a.GrantID); err != nil {
		return nil, wrapErr(err)
	}
	a.Duration = core.Duration(time.Duration(dur) * time.Second)
	a.Approvals = []core.Approval{}
	_ = json.Unmarshal([]byte(approvals), &a.Approvals)
	a.CreatedAt, a.DecidedAt = mustTime(created), scanNullTime(decided)
	return &a, nil
}

func (s *Store) CreateRequest(ctx context.Context, a *core.AccessRequest) error {
	if a.ID == "" {
		a.ID = ids.New(ids.Request)
	}
	if a.CreatedAt.IsZero() {
		a.CreatedAt = time.Now().UTC()
	}
	if a.Status == "" {
		a.Status = core.RequestPending
	}
	if a.Required < 1 {
		a.Required = 1
	}
	ap, _ := json.Marshal(nonNilApprovals(a.Approvals))
	_, err := s.DB.ExecContext(ctx, `INSERT INTO access_requests(id,user_id,target_id,login,reason,duration_s,policy,status,approvals,required,created_at,decided_at,grant_id) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		a.ID, a.UserID, a.TargetID, a.Login, a.Reason, int64(a.Duration.D()/time.Second), a.Policy, a.Status, string(ap), a.Required, FormatTime(a.CreatedAt), nullTime(a.DecidedAt), a.GrantID)
	return wrapErr(err)
}

// UpdateRequest persists status, approvals, decided_at and grant_id. If expectStatus is non-empty
// the update only succeeds when the stored status still equals it (optimistic concurrency).
func (s *Store) UpdateRequest(ctx context.Context, a *core.AccessRequest, expectStatus string) error {
	ap, _ := json.Marshal(nonNilApprovals(a.Approvals))
	q := `UPDATE access_requests SET status=?,approvals=?,decided_at=?,grant_id=? WHERE id=?`
	args := []any{a.Status, string(ap), nullTime(a.DecidedAt), a.GrantID, a.ID}
	if expectStatus != "" {
		q += ` AND status=?`
		args = append(args, expectStatus)
	}
	res, err := s.DB.ExecContext(ctx, q, args...)
	return affected(res, err)
}

func (s *Store) GetRequest(ctx context.Context, id string) (*core.AccessRequest, error) {
	return scanRequest(s.DB.QueryRowContext(ctx, `SELECT `+reqCols+reqFrom+` WHERE r.id=?`, id))
}

// ListRequests filters by user (empty = all) and status (empty = all), newest first.
func (s *Store) ListRequests(ctx context.Context, userID, status string, limit int) ([]*core.AccessRequest, error) {
	q := `SELECT ` + reqCols + reqFrom + ` WHERE 1=1`
	var args []any
	if userID != "" {
		q += ` AND r.user_id=?`
		args = append(args, userID)
	}
	if status != "" {
		q += ` AND r.status=?`
		args = append(args, status)
	}
	if limit <= 0 {
		limit = 200
	}
	q += ` ORDER BY r.created_at DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.DB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*core.AccessRequest
	for rows.Next() {
		a, err := scanRequest(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func nonNilApprovals(a []core.Approval) []core.Approval {
	if a == nil {
		return []core.Approval{}
	}
	return a
}

// ---------- tickets ----------

const ticketCols = `id,secret_hash,target_id,login,label,valid_until,uses_left,created_by,created_at`

func scanTicket(r interface{ Scan(...any) error }) (*core.Ticket, error) {
	var t core.Ticket
	var vu, created string
	if err := r.Scan(&t.ID, &t.SecretHash, &t.TargetID, &t.Login, &t.Label, &vu, &t.UsesLeft, &t.CreatedBy, &created); err != nil {
		return nil, wrapErr(err)
	}
	t.ValidUntil, t.CreatedAt = mustTime(vu), mustTime(created)
	return &t, nil
}

// CreateTicket stores a ticket; the caller generates the secret and passes its hash in t.SecretHash.
func (s *Store) CreateTicket(ctx context.Context, t *core.Ticket) error {
	if t.ID == "" {
		t.ID = ids.New(ids.Ticket)
	}
	if t.CreatedAt.IsZero() {
		t.CreatedAt = time.Now().UTC()
	}
	_, err := s.DB.ExecContext(ctx, `INSERT INTO tickets(`+ticketCols+`) VALUES(?,?,?,?,?,?,?,?,?)`,
		t.ID, t.SecretHash, t.TargetID, t.Login, t.Label, FormatTime(t.ValidUntil), t.UsesLeft, t.CreatedBy, FormatTime(t.CreatedAt))
	return wrapErr(err)
}

// RedeemTicket atomically consumes one use of the ticket whose secret hashes to secretHash.
// It returns ErrNotFound if the ticket does not exist, is expired or used up.
func (s *Store) RedeemTicket(ctx context.Context, secretHash string, now time.Time) (*core.Ticket, error) {
	return scanTicket(s.DB.QueryRowContext(ctx, `UPDATE tickets SET uses_left=uses_left-1
		WHERE secret_hash=? AND uses_left>0 AND valid_until>? RETURNING `+ticketCols, secretHash, FormatTime(now)))
}

func (s *Store) ListTickets(ctx context.Context) ([]*core.Ticket, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+ticketCols+` FROM tickets ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*core.Ticket
	for rows.Next() {
		t, err := scanTicket(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *Store) DeleteTicket(ctx context.Context, id string) error {
	res, err := s.DB.ExecContext(ctx, `DELETE FROM tickets WHERE id=?`, id)
	return affected(res, err)
}

// ---------- sessions ----------

const sessionCols = `id,user_id,user_name,target_id,target_name,login,client_ip,client_version,via,policy,started_at,ended_at,end_reason,recording_id`

func scanSession(r interface{ Scan(...any) error }) (*core.Session, error) {
	var x core.Session
	var started string
	var ended sql.NullString
	if err := r.Scan(&x.ID, &x.UserID, &x.UserName, &x.TargetID, &x.TargetName, &x.Login, &x.ClientIP, &x.ClientVersion, &x.Via, &x.Policy, &started, &ended, &x.EndReason, &x.RecordingID); err != nil {
		return nil, wrapErr(err)
	}
	x.StartedAt, x.EndedAt = mustTime(started), scanNullTime(ended)
	return &x, nil
}

func (s *Store) CreateSession(ctx context.Context, x *core.Session) error {
	if x.ID == "" {
		x.ID = ids.New(ids.Session)
	}
	if x.StartedAt.IsZero() {
		x.StartedAt = time.Now().UTC()
	}
	_, err := s.DB.ExecContext(ctx, `INSERT INTO sessions(`+sessionCols+`) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		x.ID, x.UserID, x.UserName, x.TargetID, x.TargetName, x.Login, x.ClientIP, x.ClientVersion, x.Via, x.Policy, FormatTime(x.StartedAt), nullTime(x.EndedAt), x.EndReason, x.RecordingID)
	return wrapErr(err)
}

func (s *Store) SetSessionRecording(ctx context.Context, id, recID string) error {
	res, err := s.DB.ExecContext(ctx, `UPDATE sessions SET recording_id=? WHERE id=?`, recID, id)
	return affected(res, err)
}

func (s *Store) EndSession(ctx context.Context, id, reason string, at time.Time) error {
	res, err := s.DB.ExecContext(ctx, `UPDATE sessions SET ended_at=?, end_reason=? WHERE id=? AND ended_at IS NULL`, FormatTime(at), reason, id)
	return affected(res, err)
}

func (s *Store) GetSession(ctx context.Context, id string) (*core.Session, error) {
	return scanSession(s.DB.QueryRowContext(ctx, `SELECT `+sessionCols+` FROM sessions WHERE id=?`, id))
}

type SessionFilter struct {
	UserID string
	Target string
	Active *bool
	Before time.Time // started_at < Before (cursor)
	Limit  int
}

func (s *Store) ListSessions(ctx context.Context, f SessionFilter) ([]*core.Session, error) {
	q := `SELECT ` + sessionCols + ` FROM sessions WHERE 1=1`
	var args []any
	if f.UserID != "" {
		q += ` AND user_id=?`
		args = append(args, f.UserID)
	}
	if f.Target != "" {
		q += ` AND target_name=?`
		args = append(args, f.Target)
	}
	if f.Active != nil {
		if *f.Active {
			q += ` AND ended_at IS NULL`
		} else {
			q += ` AND ended_at IS NOT NULL`
		}
	}
	if !f.Before.IsZero() {
		q += ` AND started_at<?`
		args = append(args, FormatTime(f.Before))
	}
	if f.Limit <= 0 || f.Limit > 500 {
		f.Limit = 100
	}
	q += ` ORDER BY started_at DESC LIMIT ?`
	args = append(args, f.Limit)
	rows, err := s.DB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*core.Session
	for rows.Next() {
		x, err := scanSession(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, rows.Err()
}

// CloseDanglingSessions marks sessions without end (e.g. after a crash) as ended. Returns their ids.
func (s *Store) CloseDanglingSessions(ctx context.Context, reason string) ([]string, error) {
	rows, err := s.DB.QueryContext(ctx, `UPDATE sessions SET ended_at=?, end_reason=? WHERE ended_at IS NULL RETURNING id`, FormatTime(time.Now()), reason)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}
