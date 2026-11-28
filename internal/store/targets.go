package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"

	"github.com/devpatf/ferret/internal/core"
	"github.com/devpatf/ferret/internal/ids"
)

// ---------- targets ----------

const targetCols = `id,name,address,port,tags_json,auth,secret_enc,host_key_pins,host_ca,description,enabled,managed_by,created_at,updated_at`

func scanTarget(r interface{ Scan(...any) error }) (*core.Target, error) {
	var t core.Target
	var tags, pins, created, updated string
	var en int
	if err := r.Scan(&t.ID, &t.Name, &t.Address, &t.Port, &tags, &t.Auth, &t.SecretEnc, &pins, &t.HostCA, &t.Description, &en, &t.ManagedBy, &created, &updated); err != nil {
		return nil, wrapErr(err)
	}
	t.Tags = map[string]string{}
	_ = json.Unmarshal([]byte(tags), &t.Tags)
	t.HostKeyPins = []string{}
	_ = json.Unmarshal([]byte(pins), &t.HostKeyPins)
	t.Enabled = en == 1
	t.CreatedAt, t.UpdatedAt = mustTime(created), mustTime(updated)
	return &t, nil
}

func (s *Store) CreateTarget(ctx context.Context, t *core.Target) error {
	if t.ID == "" {
		t.ID = ids.New(ids.Target)
	}
	now := time.Now().UTC()
	t.CreatedAt, t.UpdatedAt = now, now
	if t.Port == 0 {
		t.Port = 22
	}
	if t.Auth == "" {
		t.Auth = core.TargetAuthCA
	}
	if t.ManagedBy == "" {
		t.ManagedBy = core.ManagedByUI
	}
	tags, _ := json.Marshal(nonNilMap(t.Tags))
	pins, _ := json.Marshal(nonNilSlice(t.HostKeyPins))
	_, err := s.DB.ExecContext(ctx, `INSERT INTO targets(`+targetCols+`) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		t.ID, t.Name, t.Address, t.Port, string(tags), t.Auth, t.SecretEnc, string(pins), t.HostCA, t.Description, b2i(t.Enabled), t.ManagedBy, FormatTime(now), FormatTime(now))
	return wrapErr(err)
}

func (s *Store) UpdateTarget(ctx context.Context, t *core.Target) error {
	t.UpdatedAt = time.Now().UTC()
	tags, _ := json.Marshal(nonNilMap(t.Tags))
	pins, _ := json.Marshal(nonNilSlice(t.HostKeyPins))
	res, err := s.DB.ExecContext(ctx, `UPDATE targets SET name=?,address=?,port=?,tags_json=?,auth=?,secret_enc=?,host_key_pins=?,host_ca=?,description=?,enabled=?,managed_by=?,updated_at=? WHERE id=?`,
		t.Name, t.Address, t.Port, string(tags), t.Auth, t.SecretEnc, string(pins), t.HostCA, t.Description, b2i(t.Enabled), t.ManagedBy, FormatTime(t.UpdatedAt), t.ID)
	return affected(res, err)
}

func (s *Store) DeleteTarget(ctx context.Context, id string) error {
	res, err := s.DB.ExecContext(ctx, `DELETE FROM targets WHERE id=?`, id)
	return affected(res, err)
}

func (s *Store) GetTarget(ctx context.Context, id string) (*core.Target, error) {
	return scanTarget(s.DB.QueryRowContext(ctx, `SELECT `+targetCols+` FROM targets WHERE id=?`, id))
}

func (s *Store) GetTargetByName(ctx context.Context, name string) (*core.Target, error) {
	return scanTarget(s.DB.QueryRowContext(ctx, `SELECT `+targetCols+` FROM targets WHERE name=?`, name))
}

func (s *Store) ListTargets(ctx context.Context) ([]*core.Target, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+targetCols+` FROM targets ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*core.Target
	for rows.Next() {
		t, err := scanTarget(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// ---------- policies ----------

func scanPolicy(r interface{ Scan(...any) error }) (*core.Policy, error) {
	var p core.Policy
	var id, name, body, mb, created, updated string
	var en int
	if err := r.Scan(&id, &name, &body, &en, &mb, &created, &updated); err != nil {
		return nil, wrapErr(err)
	}
	if err := json.Unmarshal([]byte(body), &p); err != nil {
		return nil, err
	}
	p.ID, p.Name, p.Enabled, p.ManagedBy = id, name, en == 1, mb
	p.CreatedAt, p.UpdatedAt = mustTime(created), mustTime(updated)
	return &p, nil
}

const policyCols = `id,name,body_json,enabled,managed_by,created_at,updated_at`

func (s *Store) CreatePolicy(ctx context.Context, p *core.Policy) error {
	if p.ID == "" {
		p.ID = ids.New(ids.Policy)
	}
	now := time.Now().UTC()
	p.CreatedAt, p.UpdatedAt = now, now
	if p.ManagedBy == "" {
		p.ManagedBy = core.ManagedByUI
	}
	body, err := json.Marshal(p)
	if err != nil {
		return err
	}
	_, err = s.DB.ExecContext(ctx, `INSERT INTO policies(`+policyCols+`) VALUES(?,?,?,?,?,?,?)`,
		p.ID, p.Name, string(body), b2i(p.Enabled), p.ManagedBy, FormatTime(now), FormatTime(now))
	return wrapErr(err)
}

func (s *Store) UpdatePolicy(ctx context.Context, p *core.Policy) error {
	p.UpdatedAt = time.Now().UTC()
	body, err := json.Marshal(p)
	if err != nil {
		return err
	}
	res, err := s.DB.ExecContext(ctx, `UPDATE policies SET name=?,body_json=?,enabled=?,managed_by=?,updated_at=? WHERE id=?`,
		p.Name, string(body), b2i(p.Enabled), p.ManagedBy, FormatTime(p.UpdatedAt), p.ID)
	return affected(res, err)
}

func (s *Store) DeletePolicy(ctx context.Context, id string) error {
	res, err := s.DB.ExecContext(ctx, `DELETE FROM policies WHERE id=?`, id)
	return affected(res, err)
}

func (s *Store) GetPolicy(ctx context.Context, id string) (*core.Policy, error) {
	return scanPolicy(s.DB.QueryRowContext(ctx, `SELECT `+policyCols+` FROM policies WHERE id=?`, id))
}

func (s *Store) GetPolicyByName(ctx context.Context, name string) (*core.Policy, error) {
	return scanPolicy(s.DB.QueryRowContext(ctx, `SELECT `+policyCols+` FROM policies WHERE name=?`, name))
}

func (s *Store) ListPolicies(ctx context.Context) ([]*core.Policy, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+policyCols+` FROM policies ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*core.Policy
	for rows.Next() {
		p, err := scanPolicy(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// ---------- settings ----------

// GetSetting decodes the JSON value of key into v. Returns ErrNotFound if unset.
func (s *Store) GetSetting(ctx context.Context, key string, v any) error {
	var raw string
	if err := s.DB.QueryRowContext(ctx, `SELECT value_json FROM settings WHERE key=?`, key).Scan(&raw); err != nil {
		return wrapErr(err)
	}
	return json.Unmarshal([]byte(raw), v)
}

func (s *Store) SetSetting(ctx context.Context, key string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = s.DB.ExecContext(ctx, `INSERT INTO settings(key,value_json,updated_at) VALUES(?,?,?)
		ON CONFLICT(key) DO UPDATE SET value_json=excluded.value_json, updated_at=excluded.updated_at`, key, string(b), FormatTime(time.Now()))
	return err
}

// AllSettings returns every setting as raw JSON.
func (s *Store) AllSettings(ctx context.Context) (map[string]json.RawMessage, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT key, value_json FROM settings`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]json.RawMessage{}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		out[k] = json.RawMessage(v)
	}
	return out, rows.Err()
}

func nonNilMap(m map[string]string) map[string]string {
	if m == nil {
		return map[string]string{}
	}
	return m
}

func nonNilSlice(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

var _ = sql.ErrNoRows
