package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"
	"time"

	"github.com/devpatf/ferret/internal/core"
	"github.com/devpatf/ferret/internal/ids"
)

// Store wraps ferret.db.
type Store struct {
	DB *sql.DB
}

func New(db *sql.DB) *Store { return &Store{DB: db} }

// OpenState opens and migrates ferret.db.
func OpenState(ctx context.Context, file string) (*Store, error) {
	db, err := Open(file)
	if err != nil {
		return nil, err
	}
	if err := Migrate(ctx, db, StateMigrations()); err != nil {
		db.Close()
		return nil, err
	}
	return New(db), nil
}

func (s *Store) Close() error { return s.DB.Close() }

// ---------- users ----------

const userCols = `id,name,email,display_name,status,source,password_hash,break_glass,created_at,last_sso_at`

func scanUser(r interface{ Scan(...any) error }) (*core.User, error) {
	var u core.User
	var created string
	var lastSSO sql.NullString
	var bg int
	if err := r.Scan(&u.ID, &u.Name, &u.Email, &u.DisplayName, &u.Status, &u.Source, &u.PasswordHash, &bg, &created, &lastSSO); err != nil {
		return nil, wrapErr(err)
	}
	u.BreakGlass = bg == 1
	u.CreatedAt = mustTime(created)
	u.LastSSOAt = scanNullTime(lastSSO)
	return &u, nil
}

func (s *Store) CreateUser(ctx context.Context, u *core.User) error {
	if u.ID == "" {
		u.ID = ids.New(ids.User)
	}
	if u.CreatedAt.IsZero() {
		u.CreatedAt = time.Now().UTC()
	}
	if u.Status == "" {
		u.Status = core.UserActive
	}
	if u.Source == "" {
		u.Source = core.SourceLocal
	}
	_, err := s.DB.ExecContext(ctx, `INSERT INTO users(`+userCols+`) VALUES(?,?,?,?,?,?,?,?,?,?)`,
		u.ID, u.Name, u.Email, u.DisplayName, u.Status, u.Source, u.PasswordHash, b2i(u.BreakGlass), FormatTime(u.CreatedAt), nullTime(u.LastSSOAt))
	return wrapErr(err)
}

func (s *Store) UpdateUser(ctx context.Context, u *core.User) error {
	res, err := s.DB.ExecContext(ctx, `UPDATE users SET name=?,email=?,display_name=?,status=?,source=?,password_hash=?,break_glass=?,last_sso_at=? WHERE id=?`,
		u.Name, u.Email, u.DisplayName, u.Status, u.Source, u.PasswordHash, b2i(u.BreakGlass), nullTime(u.LastSSOAt), u.ID)
	return affected(res, err)
}

func (s *Store) DeleteUser(ctx context.Context, id string) error {
	res, err := s.DB.ExecContext(ctx, `DELETE FROM users WHERE id=?`, id)
	if err == nil {
		_, _ = s.DB.ExecContext(ctx, `DELETE FROM role_bindings WHERE subject_kind='user' AND subject_id=?`, id)
	}
	return affected(res, err)
}

func (s *Store) GetUser(ctx context.Context, id string) (*core.User, error) {
	return scanUser(s.DB.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE id=?`, id))
}

func (s *Store) GetUserByName(ctx context.Context, name string) (*core.User, error) {
	return scanUser(s.DB.QueryRowContext(ctx, `SELECT `+userCols+` FROM users WHERE name=?`, name))
}

func (s *Store) ListUsers(ctx context.Context) ([]*core.User, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+userCols+` FROM users ORDER BY name`)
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

func (s *Store) CountUsers(ctx context.Context) (int, error) {
	var n int
	err := s.DB.QueryRowContext(ctx, `SELECT count(*) FROM users`).Scan(&n)
	return n, err
}

// ---------- OIDC identities ----------

func (s *Store) GetUserByIdentity(ctx context.Context, provider, subject string) (*core.User, error) {
	return scanUser(s.DB.QueryRowContext(ctx, `SELECT `+prefixCols("u", userCols)+` FROM users u JOIN identities i ON i.user_id=u.id WHERE i.provider=? AND i.subject=?`, provider, subject))
}

func (s *Store) UpsertIdentity(ctx context.Context, userID, provider, subject string, claims map[string]any) error {
	b, _ := json.Marshal(claims)
	_, err := s.DB.ExecContext(ctx, `INSERT INTO identities(user_id,provider,subject,claims_json,updated_at) VALUES(?,?,?,?,?)
		ON CONFLICT(provider,subject) DO UPDATE SET claims_json=excluded.claims_json, updated_at=excluded.updated_at`,
		userID, provider, subject, string(b), FormatTime(time.Now()))
	return wrapErr(err)
}

// IdentityClaims returns the last stored claims per provider for a user (for the claim-mapping preview).
func (s *Store) IdentityClaims(ctx context.Context, userID string) (map[string]map[string]any, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT provider, claims_json FROM identities WHERE user_id=?`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]map[string]any{}
	for rows.Next() {
		var p, c string
		if err := rows.Scan(&p, &c); err != nil {
			return nil, err
		}
		m := map[string]any{}
		_ = json.Unmarshal([]byte(c), &m)
		out[p] = m
	}
	return out, rows.Err()
}

// ---------- groups ----------

func (s *Store) CreateGroup(ctx context.Context, g *core.Group) error {
	if g.ID == "" {
		g.ID = ids.New(ids.Group)
	}
	if g.Source == "" {
		g.Source = "local"
	}
	_, err := s.DB.ExecContext(ctx, `INSERT INTO groups(id,name,source,idp_ref) VALUES(?,?,?,?)`, g.ID, g.Name, g.Source, g.IdPRef)
	return wrapErr(err)
}

func (s *Store) GetGroupByName(ctx context.Context, name string) (*core.Group, error) {
	var g core.Group
	err := s.DB.QueryRowContext(ctx, `SELECT id,name,source,idp_ref FROM groups WHERE name=?`, name).Scan(&g.ID, &g.Name, &g.Source, &g.IdPRef)
	if err != nil {
		return nil, wrapErr(err)
	}
	return &g, nil
}

func (s *Store) DeleteGroup(ctx context.Context, id string) error {
	res, err := s.DB.ExecContext(ctx, `DELETE FROM groups WHERE id=?`, id)
	if err == nil {
		_, _ = s.DB.ExecContext(ctx, `DELETE FROM role_bindings WHERE subject_kind='group' AND subject_id=?`, id)
	}
	return affected(res, err)
}

func (s *Store) ListGroups(ctx context.Context) ([]*core.Group, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id,name,source,idp_ref FROM groups ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*core.Group
	for rows.Next() {
		var g core.Group
		if err := rows.Scan(&g.ID, &g.Name, &g.Source, &g.IdPRef); err != nil {
			return nil, err
		}
		out = append(out, &g)
	}
	return out, rows.Err()
}

func (s *Store) AddGroupMember(ctx context.Context, groupID, userID string) error {
	_, err := s.DB.ExecContext(ctx, `INSERT OR IGNORE INTO group_members(group_id,user_id) VALUES(?,?)`, groupID, userID)
	return err
}

func (s *Store) RemoveGroupMember(ctx context.Context, groupID, userID string) error {
	_, err := s.DB.ExecContext(ctx, `DELETE FROM group_members WHERE group_id=? AND user_id=?`, groupID, userID)
	return err
}

func (s *Store) GroupMembers(ctx context.Context, groupID string) ([]string, error) {
	return s.strings(ctx, `SELECT user_id FROM group_members WHERE group_id=?`, groupID)
}

// UserGroupNames returns the names of all groups the user belongs to.
func (s *Store) UserGroupNames(ctx context.Context, userID string) ([]string, error) {
	return s.strings(ctx, `SELECT g.name FROM groups g JOIN group_members m ON m.group_id=g.id WHERE m.user_id=? ORDER BY g.name`, userID)
}

// SyncIdPGroups sets the user's IdP-sourced group memberships to exactly names (creating groups as
// needed). Local group memberships are untouched.
func (s *Store) SyncIdPGroups(ctx context.Context, userID string, names []string) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM group_members WHERE user_id=? AND group_id IN (SELECT id FROM groups WHERE source='idp')`, userID); err != nil {
		return err
	}
	for _, n := range names {
		n = strings.TrimSpace(n)
		if n == "" {
			continue
		}
		var gid, src string
		err := tx.QueryRowContext(ctx, `SELECT id, source FROM groups WHERE name=?`, n).Scan(&gid, &src)
		if err == sql.ErrNoRows {
			gid = ids.New(ids.Group)
			if _, err := tx.ExecContext(ctx, `INSERT INTO groups(id,name,source,idp_ref) VALUES(?,?,'idp',?)`, gid, n, n); err != nil {
				return err
			}
		} else if err != nil {
			return err
		} else if src != "idp" {
			continue // never let an IdP claim join a local group of the same name
		}
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO group_members(group_id,user_id) VALUES(?,?)`, gid, userID); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ---------- roles ----------

func (s *Store) ListRoles(ctx context.Context) ([]string, error) {
	return s.strings(ctx, `SELECT name FROM roles ORDER BY name`)
}

// BindRole binds a role to a user or group (kind "user"/"group", id = user/group id).
func (s *Store) BindRole(ctx context.Context, role, kind, subjectID string) error {
	_, err := s.DB.ExecContext(ctx, `INSERT OR IGNORE INTO role_bindings(role_id,subject_kind,subject_id) SELECT id,?,? FROM roles WHERE name=?`, kind, subjectID, role)
	return err
}

func (s *Store) UnbindRole(ctx context.Context, role, kind, subjectID string) error {
	_, err := s.DB.ExecContext(ctx, `DELETE FROM role_bindings WHERE subject_kind=? AND subject_id=? AND role_id=(SELECT id FROM roles WHERE name=?)`, kind, subjectID, role)
	return err
}

// RoleBindings returns role → []"kind:subjectID".
func (s *Store) RoleBindings(ctx context.Context) (map[string][]string, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT r.name, b.subject_kind, b.subject_id FROM role_bindings b JOIN roles r ON r.id=b.role_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]string{}
	for rows.Next() {
		var r, k, id string
		if err := rows.Scan(&r, &k, &id); err != nil {
			return nil, err
		}
		out[r] = append(out[r], k+":"+id)
	}
	return out, rows.Err()
}

// UserRoles returns the role names bound to the user directly or via any group.
func (s *Store) UserRoles(ctx context.Context, userID string) ([]string, error) {
	return s.strings(ctx, `SELECT DISTINCT r.name FROM roles r JOIN role_bindings b ON b.role_id=r.id
		WHERE (b.subject_kind='user' AND b.subject_id=?)
		   OR (b.subject_kind='group' AND b.subject_id IN (SELECT group_id FROM group_members WHERE user_id=?))
		ORDER BY r.name`, userID, userID)
}

// CountUsersWithRole counts active users holding role (directly or via group).
func (s *Store) CountUsersWithRole(ctx context.Context, role string) (int, error) {
	var n int
	err := s.DB.QueryRowContext(ctx, `SELECT count(DISTINCT u.id) FROM users u JOIN role_bindings b ON
		((b.subject_kind='user' AND b.subject_id=u.id) OR (b.subject_kind='group' AND b.subject_id IN (SELECT group_id FROM group_members WHERE user_id=u.id)))
		JOIN roles r ON r.id=b.role_id WHERE r.name=? AND u.status='active'`, role).Scan(&n)
	return n, err
}

// IdentityFor builds a core.Identity skeleton (groups and roles) for a user.
func (s *Store) IdentityFor(ctx context.Context, u *core.User, method string) (*core.Identity, error) {
	groups, err := s.UserGroupNames(ctx, u.ID)
	if err != nil {
		return nil, err
	}
	roles, err := s.UserRoles(ctx, u.ID)
	if err != nil {
		return nil, err
	}
	return &core.Identity{UserID: u.ID, UserName: u.Name, Groups: groups, Roles: roles, Method: method, AuthTime: time.Now().UTC()}, nil
}

// ---------- SSH keys ----------

const keyCols = `id,user_id,fingerprint,public_key,comment,created_at,expires_at,sso_freshness_days,last_used_at`

func scanKey(r interface{ Scan(...any) error }) (*core.SSHKey, error) {
	var k core.SSHKey
	var created string
	var exp, used sql.NullString
	if err := r.Scan(&k.ID, &k.UserID, &k.Fingerprint, &k.PublicKey, &k.Comment, &created, &exp, &k.SSOFreshnessDays, &used); err != nil {
		return nil, wrapErr(err)
	}
	k.CreatedAt = mustTime(created)
	k.ExpiresAt = scanNullTime(exp)
	k.LastUsedAt = scanNullTime(used)
	return &k, nil
}

func (s *Store) AddSSHKey(ctx context.Context, k *core.SSHKey) error {
	if k.ID == "" {
		k.ID = ids.New(ids.Key)
	}
	if k.CreatedAt.IsZero() {
		k.CreatedAt = time.Now().UTC()
	}
	_, err := s.DB.ExecContext(ctx, `INSERT INTO ssh_keys(`+keyCols+`) VALUES(?,?,?,?,?,?,?,?,?)`,
		k.ID, k.UserID, k.Fingerprint, k.PublicKey, k.Comment, FormatTime(k.CreatedAt), nullTime(k.ExpiresAt), k.SSOFreshnessDays, nullTime(k.LastUsedAt))
	return wrapErr(err)
}

func (s *Store) GetSSHKeyByFingerprint(ctx context.Context, fp string) (*core.SSHKey, error) {
	return scanKey(s.DB.QueryRowContext(ctx, `SELECT `+keyCols+` FROM ssh_keys WHERE fingerprint=?`, fp))
}

func (s *Store) ListSSHKeys(ctx context.Context, userID string) ([]*core.SSHKey, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+keyCols+` FROM ssh_keys WHERE user_id=? ORDER BY created_at`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*core.SSHKey
	for rows.Next() {
		k, err := scanKey(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

func (s *Store) DeleteSSHKey(ctx context.Context, userID, id string) error {
	res, err := s.DB.ExecContext(ctx, `DELETE FROM ssh_keys WHERE id=? AND user_id=?`, id, userID)
	return affected(res, err)
}

func (s *Store) TouchSSHKey(ctx context.Context, id string) {
	_, _ = s.DB.ExecContext(ctx, `UPDATE ssh_keys SET last_used_at=? WHERE id=?`, FormatTime(time.Now()), id)
}

// ---------- user certificates ----------

type UserCert struct {
	Serial         uint64
	UserID         string
	KeyFingerprint string
	ValidAfter     time.Time
	ValidBefore    time.Time
	RevokedAt      *time.Time
}

func (s *Store) AddUserCert(ctx context.Context, c *UserCert) error {
	_, err := s.DB.ExecContext(ctx, `INSERT INTO user_certs(serial,user_id,key_fingerprint,valid_after,valid_before,created_at) VALUES(?,?,?,?,?,?)`,
		int64(c.Serial), c.UserID, c.KeyFingerprint, FormatTime(c.ValidAfter), FormatTime(c.ValidBefore), FormatTime(time.Now()))
	return wrapErr(err)
}

func (s *Store) GetUserCert(ctx context.Context, serial uint64) (*UserCert, error) {
	var c UserCert
	var va, vb string
	var rev sql.NullString
	var ser int64
	err := s.DB.QueryRowContext(ctx, `SELECT serial,user_id,key_fingerprint,valid_after,valid_before,revoked_at FROM user_certs WHERE serial=?`, int64(serial)).
		Scan(&ser, &c.UserID, &c.KeyFingerprint, &va, &vb, &rev)
	if err != nil {
		return nil, wrapErr(err)
	}
	c.Serial = uint64(ser)
	c.ValidAfter, c.ValidBefore, c.RevokedAt = mustTime(va), mustTime(vb), scanNullTime(rev)
	return &c, nil
}

// RevokeUserCerts revokes all not-yet-expired certificates of a user and returns their serials.
func (s *Store) RevokeUserCerts(ctx context.Context, userID string) ([]uint64, error) {
	now := FormatTime(time.Now())
	rows, err := s.DB.QueryContext(ctx, `UPDATE user_certs SET revoked_at=? WHERE user_id=? AND revoked_at IS NULL AND valid_before>? RETURNING serial`, now, userID, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []uint64
	for rows.Next() {
		var s int64
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		out = append(out, uint64(s))
	}
	return out, rows.Err()
}

// ---------- helpers ----------

func (s *Store) strings(ctx context.Context, q string, args ...any) ([]string, error) {
	rows, err := s.DB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func affected(res sql.Result, err error) error {
	if err != nil {
		return wrapErr(err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

func prefixCols(p, cols string) string {
	parts := strings.Split(cols, ",")
	for i := range parts {
		parts[i] = p + "." + parts[i]
	}
	return strings.Join(parts, ",")
}
