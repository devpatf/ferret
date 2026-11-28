package store

import (
	"context"
	"slices"
	"strings"
)

// UserGroupIDs returns the ids of all groups the user is a member of.
func (s *Store) UserGroupIDs(ctx context.Context, userID string) ([]string, error) {
	return s.strings(ctx, `SELECT group_id FROM group_members WHERE user_id=? ORDER BY group_id`, userID)
}

// SetUserCreatedBy records who created an account.
func (s *Store) SetUserCreatedBy(ctx context.Context, userID, by string) error {
	res, err := s.DB.ExecContext(ctx, `UPDATE users SET created_by=? WHERE id=?`, by, userID)
	return affected(res, err)
}

// AddRoleGrantedBy adds user ids to the set of people who granted userID a staff role.
func (s *Store) AddRoleGrantedBy(ctx context.Context, userID string, by ...string) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var cur string
	if err := tx.QueryRowContext(ctx, `SELECT role_granted_by FROM users WHERE id=?`, userID).Scan(&cur); err != nil {
		return wrapErr(err)
	}
	set := splitIDs(cur)
	for _, b := range by {
		if b != "" && !slices.Contains(set, b) {
			set = append(set, b)
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE users SET role_granted_by=? WHERE id=?`, strings.Join(set, ","), userID); err != nil {
		return err
	}
	return tx.Commit()
}

// UserProvenance returns who created the account and who ever granted it a staff role.
func (s *Store) UserProvenance(ctx context.Context, userID string) (createdBy string, grantedBy []string, err error) {
	var g string
	err = s.DB.QueryRowContext(ctx, `SELECT created_by, role_granted_by FROM users WHERE id=?`, userID).Scan(&createdBy, &g)
	if err != nil {
		return "", nil, wrapErr(err)
	}
	return createdBy, splitIDs(g), nil
}

// IdPRoles returns the roles granted to a user by provider's role_map.
func (s *Store) IdPRoles(ctx context.Context, userID, provider string) ([]string, error) {
	return s.strings(ctx, `SELECT role FROM idp_role_bindings WHERE user_id=? AND provider=? ORDER BY role`, userID, provider)
}

func splitIDs(s string) []string {
	out := []string{}
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// IdentitySubject returns the subject of the user's identity at provider.
func (s *Store) IdentitySubject(ctx context.Context, userID, provider string) (string, error) {
	var sub string
	err := s.DB.QueryRowContext(ctx, `SELECT subject FROM identities WHERE user_id=? AND provider=?`, userID, provider).Scan(&sub)
	return sub, wrapErr(err)
}
