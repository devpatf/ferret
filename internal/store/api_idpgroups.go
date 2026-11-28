package store

import (
	"context"
	"database/sql"
	"strings"

	"github.com/devpatf/ferret/internal/ids"
)

// SyncProviderGroups sets the user's IdP-sourced group memberships to exactly names (creating groups
// with source "idp" and idp_ref = provider as needed). Names are normally provider-prefixed
// ("corp:db-team", see auth.MapClaims) unless group_map maps them explicitly. As with
// SyncIdPGroups, an IdP claim never joins a local group of the same name; it also never joins an IdP
// group created for another provider. Groups created by the old unprefixed sync (idp_ref = name)
// are still joined when an explicit mapping names them.
func (s *Store) SyncProviderGroups(ctx context.Context, userID, provider string, names []string) error {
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
		var gid, src, ref string
		err := tx.QueryRowContext(ctx, `SELECT id, source, idp_ref FROM groups WHERE name=?`, n).Scan(&gid, &src, &ref)
		if err == sql.ErrNoRows {
			gid = ids.New(ids.Group)
			if _, err := tx.ExecContext(ctx, `INSERT INTO groups(id,name,source,idp_ref) VALUES(?,?,'idp',?)`, gid, n, provider); err != nil {
				return err
			}
		} else if err != nil {
			return err
		} else if src != "idp" || (ref != provider && ref != n) {
			continue // a local group, or another provider's group
		}
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO group_members(group_id,user_id) VALUES(?,?)`, gid, userID); err != nil {
			return err
		}
	}
	return tx.Commit()
}
