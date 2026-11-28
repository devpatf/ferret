package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"

	"github.com/devpatf/ferret/internal/core"
	"github.com/devpatf/ferret/internal/ids"
)

// ---------- MFA factors ----------

// MFA factor kinds.
const (
	MFATOTP     = "totp"
	MFAWebAuthn = "webauthn"
)

// MFAFactor is a second factor; Data is encrypted (secrets.Box, purpose "mfa:<id>").
type MFAFactor struct {
	ID         string     `json:"id"`
	UserID     string     `json:"-"`
	Kind       string     `json:"kind"`
	Name       string     `json:"name"`
	DataEnc    []byte     `json:"-"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at"`
}

const mfaCols = `id,user_id,kind,name,data_enc,created_at,last_used_at`

func scanMFA(r interface{ Scan(...any) error }) (*MFAFactor, error) {
	var f MFAFactor
	var created string
	var used sql.NullString
	if err := r.Scan(&f.ID, &f.UserID, &f.Kind, &f.Name, &f.DataEnc, &created, &used); err != nil {
		return nil, wrapErr(err)
	}
	f.CreatedAt, f.LastUsedAt = mustTime(created), scanNullTime(used)
	return &f, nil
}

// NewMFAFactorID allocates an id so callers can bind the encryption purpose before inserting.
func NewMFAFactorID() string { return ids.New(ids.MFA) }

func (s *Store) CreateMFAFactor(ctx context.Context, f *MFAFactor) error {
	if f.ID == "" {
		f.ID = NewMFAFactorID()
	}
	if f.CreatedAt.IsZero() {
		f.CreatedAt = time.Now().UTC()
	}
	_, err := s.DB.ExecContext(ctx, `INSERT INTO mfa_factors(`+mfaCols+`) VALUES(?,?,?,?,?,?,?)`,
		f.ID, f.UserID, f.Kind, f.Name, f.DataEnc, FormatTime(f.CreatedAt), nullTime(f.LastUsedAt))
	return wrapErr(err)
}

func (s *Store) ListMFAFactors(ctx context.Context, userID string) ([]*MFAFactor, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+mfaCols+` FROM mfa_factors WHERE user_id=? ORDER BY created_at`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*MFAFactor{}
	for rows.Next() {
		f, err := scanMFA(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

func (s *Store) GetMFAFactor(ctx context.Context, id string) (*MFAFactor, error) {
	return scanMFA(s.DB.QueryRowContext(ctx, `SELECT `+mfaCols+` FROM mfa_factors WHERE id=?`, id))
}

// UpdateMFAFactorData replaces the encrypted data (e.g. TOTP replay counter, WebAuthn sign count).
func (s *Store) UpdateMFAFactorData(ctx context.Context, id string, dataEnc []byte, usedAt time.Time) error {
	res, err := s.DB.ExecContext(ctx, `UPDATE mfa_factors SET data_enc=?, last_used_at=? WHERE id=?`, dataEnc, FormatTime(usedAt), id)
	return affected(res, err)
}

// SwapMFAFactorData replaces the encrypted data only if it still equals oldEnc (compare-and-swap).
// It returns ErrConflict when another request updated the factor first (e.g. a parallel use of the
// same TOTP code) and ErrNotFound when the factor no longer exists.
func (s *Store) SwapMFAFactorData(ctx context.Context, id string, oldEnc, newEnc []byte, usedAt time.Time) error {
	res, err := s.DB.ExecContext(ctx, `UPDATE mfa_factors SET data_enc=?, last_used_at=? WHERE id=? AND data_enc=?`, newEnc, FormatTime(usedAt), id, oldEnc)
	if err != nil {
		return wrapErr(err)
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		if _, err := s.GetMFAFactor(ctx, id); err != nil {
			return err
		}
		return ErrConflict
	}
	return nil
}

func (s *Store) DeleteMFAFactor(ctx context.Context, userID, id string) error {
	res, err := s.DB.ExecContext(ctx, `DELETE FROM mfa_factors WHERE id=? AND user_id=?`, id, userID)
	return affected(res, err)
}

// ---------- API tokens ----------

// APIToken is a bearer token (`fer_<secret>`); only the SHA-256 of the full token is stored.
type APIToken struct {
	ID         string     `json:"id"`
	UserID     string     `json:"user_id"`
	Name       string     `json:"name"`
	Hash       string     `json:"-"`
	Scopes     []string   `json:"scopes"`
	CreatedAt  time.Time  `json:"created_at"`
	ExpiresAt  *time.Time `json:"expires_at"`
	LastUsedAt *time.Time `json:"last_used_at"`
}

const tokenCols = `id,user_id,name,hash,scopes,created_at,expires_at,last_used_at`

func scanToken(r interface{ Scan(...any) error }) (*APIToken, error) {
	var t APIToken
	var scopes, created string
	var exp, used sql.NullString
	if err := r.Scan(&t.ID, &t.UserID, &t.Name, &t.Hash, &scopes, &created, &exp, &used); err != nil {
		return nil, wrapErr(err)
	}
	t.Scopes = []string{}
	_ = json.Unmarshal([]byte(scopes), &t.Scopes)
	t.CreatedAt, t.ExpiresAt, t.LastUsedAt = mustTime(created), scanNullTime(exp), scanNullTime(used)
	return &t, nil
}

func (s *Store) CreateAPIToken(ctx context.Context, t *APIToken) error {
	if t.ID == "" {
		t.ID = ids.New(ids.Token)
	}
	if t.CreatedAt.IsZero() {
		t.CreatedAt = time.Now().UTC()
	}
	sc, _ := json.Marshal(nonNilSlice(t.Scopes))
	_, err := s.DB.ExecContext(ctx, `INSERT INTO api_tokens(`+tokenCols+`) VALUES(?,?,?,?,?,?,?,?)`,
		t.ID, t.UserID, t.Name, t.Hash, string(sc), FormatTime(t.CreatedAt), nullTime(t.ExpiresAt), nullTime(t.LastUsedAt))
	return wrapErr(err)
}

func (s *Store) GetAPITokenByHash(ctx context.Context, hash string) (*APIToken, error) {
	return scanToken(s.DB.QueryRowContext(ctx, `SELECT `+tokenCols+` FROM api_tokens WHERE hash=?`, hash))
}

func (s *Store) GetAPIToken(ctx context.Context, id string) (*APIToken, error) {
	return scanToken(s.DB.QueryRowContext(ctx, `SELECT `+tokenCols+` FROM api_tokens WHERE id=?`, id))
}

func (s *Store) ListAPITokens(ctx context.Context, userID string) ([]*APIToken, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+tokenCols+` FROM api_tokens WHERE user_id=? ORDER BY created_at DESC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*APIToken{}
	for rows.Next() {
		t, err := scanToken(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *Store) DeleteAPIToken(ctx context.Context, userID, id string) error {
	res, err := s.DB.ExecContext(ctx, `DELETE FROM api_tokens WHERE id=? AND user_id=?`, id, userID)
	return affected(res, err)
}

// DeleteUserAPITokens revokes all tokens of a user.
func (s *Store) DeleteUserAPITokens(ctx context.Context, userID string) error {
	_, err := s.DB.ExecContext(ctx, `DELETE FROM api_tokens WHERE user_id=?`, userID)
	return err
}

// DeleteUserCLITokens revokes the `ferret login` tokens (scope cli) of a user and returns how many
// were removed.
func (s *Store) DeleteUserCLITokens(ctx context.Context, userID string) (int, error) {
	res, err := s.DB.ExecContext(ctx, `DELETE FROM api_tokens WHERE user_id=? AND scopes LIKE '%"cli"%'`, userID)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}

func (s *Store) TouchAPIToken(ctx context.Context, id string, at time.Time) {
	_, _ = s.DB.ExecContext(ctx, `UPDATE api_tokens SET last_used_at=? WHERE id=?`, FormatTime(at), id)
}

// ---------- users / groups helpers ----------

// CountBreakGlass counts users flagged as break-glass accounts.
func (s *Store) CountBreakGlass(ctx context.Context) (int, error) {
	var n int
	err := s.DB.QueryRowContext(ctx, `SELECT count(*) FROM users WHERE break_glass=1`).Scan(&n)
	return n, err
}

// UsersWithRole returns active users holding role directly or via a group.
func (s *Store) UsersWithRole(ctx context.Context, role string) ([]*core.User, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT DISTINCT `+prefixCols("u", userCols)+` FROM users u JOIN role_bindings b ON
		((b.subject_kind='user' AND b.subject_id=u.id) OR (b.subject_kind='group' AND b.subject_id IN (SELECT group_id FROM group_members WHERE user_id=u.id)))
		JOIN roles r ON r.id=b.role_id WHERE r.name=? AND u.status='active' ORDER BY u.name`, role)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*core.User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

func (s *Store) GetGroup(ctx context.Context, id string) (*core.Group, error) {
	var g core.Group
	err := s.DB.QueryRowContext(ctx, `SELECT id,name,source,idp_ref FROM groups WHERE id=?`, id).Scan(&g.ID, &g.Name, &g.Source, &g.IdPRef)
	if err != nil {
		return nil, wrapErr(err)
	}
	return &g, nil
}

func (s *Store) UpdateGroup(ctx context.Context, g *core.Group) error {
	res, err := s.DB.ExecContext(ctx, `UPDATE groups SET name=? WHERE id=?`, g.Name, g.ID)
	return affected(res, err)
}

// SetGroupMembers replaces the members of a group.
func (s *Store) SetGroupMembers(ctx context.Context, groupID string, userIDs []string) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM group_members WHERE group_id=?`, groupID); err != nil {
		return err
	}
	for _, u := range userIDs {
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO group_members(group_id,user_id) VALUES(?,?)`, groupID, u); err != nil {
			return wrapErr(err)
		}
	}
	return tx.Commit()
}

// SubjectRoles returns the roles bound directly to a user or group (kind "user"/"group").
func (s *Store) SubjectRoles(ctx context.Context, kind, id string) ([]string, error) {
	return s.strings(ctx, `SELECT r.name FROM roles r JOIN role_bindings b ON b.role_id=r.id WHERE b.subject_kind=? AND b.subject_id=? ORDER BY r.name`, kind, id)
}

// SetSubjectRoles replaces the roles bound directly to a user or group.
func (s *Store) SetSubjectRoles(ctx context.Context, kind, id string, roles []string) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM role_bindings WHERE subject_kind=? AND subject_id=?`, kind, id); err != nil {
		return err
	}
	for _, r := range roles {
		res, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO role_bindings(role_id,subject_kind,subject_id) SELECT id,?,? FROM roles WHERE name=?`, kind, id, r)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			var exists int
			_ = tx.QueryRowContext(ctx, `SELECT count(*) FROM roles WHERE name=?`, r).Scan(&exists)
			if exists == 0 {
				return ErrNotFound
			}
		}
	}
	if kind == "user" {
		// roles set explicitly by an admin are no longer IdP-managed
		if _, err := tx.ExecContext(ctx, `DELETE FROM idp_role_bindings WHERE user_id=?`, id); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// SyncIdPRoles makes the IdP-granted roles of a user for provider exactly roles: roles granted by
// an earlier sync but no longer present are unbound, new ones bound. Manually bound roles stay.
func (s *Store) SyncIdPRoles(ctx context.Context, userID, provider string, roles []string) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	want := map[string]bool{}
	for _, r := range roles {
		want[r] = true
	}
	rows, err := tx.QueryContext(ctx, `SELECT role FROM idp_role_bindings WHERE user_id=? AND provider=?`, userID, provider)
	if err != nil {
		return err
	}
	var have []string
	for rows.Next() {
		var r string
		if err := rows.Scan(&r); err != nil {
			rows.Close()
			return err
		}
		have = append(have, r)
	}
	rows.Close()
	haveSet := map[string]bool{}
	for _, r := range have {
		haveSet[r] = true
		if !want[r] {
			if _, err := tx.ExecContext(ctx, `DELETE FROM role_bindings WHERE subject_kind='user' AND subject_id=? AND role_id=(SELECT id FROM roles WHERE name=?)`, userID, r); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM idp_role_bindings WHERE user_id=? AND provider=? AND role=?`, userID, provider, r); err != nil {
				return err
			}
		}
	}
	for r := range want {
		if haveSet[r] {
			continue
		}
		var already int
		_ = tx.QueryRowContext(ctx, `SELECT count(*) FROM role_bindings b JOIN roles x ON x.id=b.role_id WHERE b.subject_kind='user' AND b.subject_id=? AND x.name=?`, userID, r).Scan(&already)
		if already > 0 {
			continue // bound manually: leave it unmanaged
		}
		res, err := tx.ExecContext(ctx, `INSERT INTO role_bindings(role_id,subject_kind,subject_id) SELECT id,'user',? FROM roles WHERE name=?`, userID, r)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			continue // unknown role in role_map
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO idp_role_bindings(user_id,provider,role) VALUES(?,?,?)`, userID, provider, r); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// UserIDByIdentity returns the user id linked to provider/subject.
func (s *Store) UserIDByIdentity(ctx context.Context, provider, subject string) (string, error) {
	var id string
	err := s.DB.QueryRowContext(ctx, `SELECT user_id FROM identities WHERE provider=? AND subject=?`, provider, subject).Scan(&id)
	return id, wrapErr(err)
}

// HasIdentity reports whether the user has an identity at provider.
func (s *Store) HasIdentity(ctx context.Context, userID, provider string) (bool, error) {
	var n int
	err := s.DB.QueryRowContext(ctx, `SELECT count(*) FROM identities WHERE user_id=? AND provider=?`, userID, provider).Scan(&n)
	return n > 0, err
}

// ---------- JIT helpers ----------

// ExpirePendingRequests marks pending requests created before cutoff as expired and returns them.
func (s *Store) ExpirePendingRequests(ctx context.Context, cutoff, now time.Time) ([]string, error) {
	return s.strings(ctx, `UPDATE access_requests SET status='expired', decided_at=? WHERE status='pending' AND created_at<? RETURNING id`,
		FormatTime(now), FormatTime(cutoff))
}

// ListGrantsHistory returns grants (incl. revoked/expired) newest first.
func (s *Store) ListGrantsHistory(ctx context.Context, userID string, limit int) ([]*core.Grant, error) {
	q := `SELECT ` + grantCols + ` FROM grants`
	var args []any
	if userID != "" {
		q += ` WHERE user_id=?`
		args = append(args, userID)
	}
	if limit <= 0 {
		limit = 200
	}
	rows, err := s.DB.QueryContext(ctx, q+` ORDER BY valid_from DESC LIMIT ?`, append(args, limit)...)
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

// GetTicket returns a ticket by id.
func (s *Store) GetTicket(ctx context.Context, id string) (*core.Ticket, error) {
	return scanTicket(s.DB.QueryRowContext(ctx, `SELECT `+ticketCols+` FROM tickets WHERE id=?`, id))
}

// ---------- dual control ----------

// Proposal statuses.
const (
	ProposalPending  = "pending"
	ProposalApproved = "approved"
	ProposalRejected = "rejected"
	ProposalExpired  = "expired"
)

// Proposal is a four-eyes change of a gated setting.
type Proposal struct {
	ID            string          `json:"id"`
	Key           string          `json:"key"`
	ValueEnc      []byte          `json:"-"`
	Display       json.RawMessage `json:"change"` // {"before":…, "after":…} redacted
	Reason        string          `json:"reason,omitempty"`
	ProposerID    string          `json:"proposer_id"`
	ProposerName  string          `json:"proposer_name"`
	Status        string          `json:"status"`
	CreatedAt     time.Time       `json:"created_at"`
	ExpiresAt     time.Time       `json:"expires_at"`
	DecidedBy     string          `json:"decided_by,omitempty"`
	DecidedByName string          `json:"decided_by_name,omitempty"`
	DecidedAt     *time.Time      `json:"decided_at,omitempty"`
	Comment       string          `json:"comment,omitempty"`
}

const proposalCols = `id,key,value_enc,display_json,reason,proposer_id,proposer_name,status,created_at,expires_at,decided_by,decided_by_name,decided_at,comment`

func scanProposal(r interface{ Scan(...any) error }) (*Proposal, error) {
	var p Proposal
	var disp, created, exp string
	var decided sql.NullString
	if err := r.Scan(&p.ID, &p.Key, &p.ValueEnc, &disp, &p.Reason, &p.ProposerID, &p.ProposerName, &p.Status, &created, &exp, &p.DecidedBy, &p.DecidedByName, &decided, &p.Comment); err != nil {
		return nil, wrapErr(err)
	}
	p.Display = json.RawMessage(disp)
	p.CreatedAt, p.ExpiresAt, p.DecidedAt = mustTime(created), mustTime(exp), scanNullTime(decided)
	return &p, nil
}

func (s *Store) CreateProposal(ctx context.Context, p *Proposal) error {
	if p.ID == "" {
		p.ID = ids.New("dc")
	}
	if p.CreatedAt.IsZero() {
		p.CreatedAt = time.Now().UTC()
	}
	if p.Status == "" {
		p.Status = ProposalPending
	}
	_, err := s.DB.ExecContext(ctx, `INSERT INTO dual_control_proposals(`+proposalCols+`) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		p.ID, p.Key, p.ValueEnc, string(p.Display), p.Reason, p.ProposerID, p.ProposerName, p.Status, FormatTime(p.CreatedAt), FormatTime(p.ExpiresAt),
		p.DecidedBy, p.DecidedByName, nullTime(p.DecidedAt), p.Comment)
	return wrapErr(err)
}

func (s *Store) GetProposal(ctx context.Context, id string) (*Proposal, error) {
	return scanProposal(s.DB.QueryRowContext(ctx, `SELECT `+proposalCols+` FROM dual_control_proposals WHERE id=?`, id))
}

// DecideProposal sets the final status of a pending proposal (optimistic: fails with ErrNotFound if
// it is no longer pending).
func (s *Store) DecideProposal(ctx context.Context, p *Proposal) error {
	res, err := s.DB.ExecContext(ctx, `UPDATE dual_control_proposals SET status=?, decided_by=?, decided_by_name=?, decided_at=?, comment=? WHERE id=? AND status='pending'`,
		p.Status, p.DecidedBy, p.DecidedByName, nullTime(p.DecidedAt), p.Comment, p.ID)
	return affected(res, err)
}

// ListProposals lists proposals filtered by status ("" = all), newest first.
func (s *Store) ListProposals(ctx context.Context, status string, limit int) ([]*Proposal, error) {
	q := `SELECT ` + proposalCols + ` FROM dual_control_proposals`
	var args []any
	if status != "" {
		q += ` WHERE status=?`
		args = append(args, status)
	}
	if limit <= 0 {
		limit = 200
	}
	rows, err := s.DB.QueryContext(ctx, q+` ORDER BY created_at DESC LIMIT ?`, append(args, limit)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Proposal{}
	for rows.Next() {
		p, err := scanProposal(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// ExpireProposals marks pending proposals past their expiry as expired.
func (s *Store) ExpireProposals(ctx context.Context, now time.Time) ([]string, error) {
	return s.strings(ctx, `UPDATE dual_control_proposals SET status='expired', decided_at=? WHERE status='pending' AND expires_at<=? RETURNING id`,
		FormatTime(now), FormatTime(now))
}

// GroupManagedBy returns the managed_by marker of a group ("ui" or "file").
func (s *Store) GroupManagedBy(ctx context.Context, id string) (string, error) {
	var mb string
	err := s.DB.QueryRowContext(ctx, `SELECT managed_by FROM groups WHERE id=?`, id).Scan(&mb)
	return mb, wrapErr(err)
}

// SetGroupManagedBy sets the managed_by marker of a group.
func (s *Store) SetGroupManagedBy(ctx context.Context, id, managedBy string) error {
	res, err := s.DB.ExecContext(ctx, `UPDATE groups SET managed_by=? WHERE id=?`, managedBy, id)
	return affected(res, err)
}
