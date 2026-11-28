-- Ferret state database (ferret.db). Timestamps are RFC 3339 UTC text, JSON columns are TEXT.
-- Migration ranges: 0001-0099 foundation, 0100-0199 auth/api, 0200-0299 recording, 0300-0399 ssh.

CREATE TABLE users (
    id            TEXT PRIMARY KEY,
    name          TEXT NOT NULL UNIQUE COLLATE NOCASE,
    email         TEXT NOT NULL DEFAULT '',
    display_name  TEXT NOT NULL DEFAULT '',
    status        TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','disabled')),
    source        TEXT NOT NULL DEFAULT 'local',
    password_hash TEXT NOT NULL DEFAULT '',
    break_glass   INTEGER NOT NULL DEFAULT 0,
    created_at    TEXT NOT NULL,
    last_sso_at   TEXT
);

CREATE TABLE identities (
    user_id     TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    provider    TEXT NOT NULL,
    subject     TEXT NOT NULL,
    claims_json TEXT NOT NULL DEFAULT '{}',
    updated_at  TEXT NOT NULL,
    PRIMARY KEY (provider, subject)
);
CREATE INDEX identities_user ON identities(user_id);

CREATE TABLE mfa_factors (
    id           TEXT PRIMARY KEY,
    user_id      TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    kind         TEXT NOT NULL CHECK (kind IN ('totp','webauthn')),
    name         TEXT NOT NULL DEFAULT '',
    data_enc     BLOB NOT NULL,
    created_at   TEXT NOT NULL,
    last_used_at TEXT
);
CREATE INDEX mfa_user ON mfa_factors(user_id);

CREATE TABLE ssh_keys (
    id                 TEXT PRIMARY KEY,
    user_id            TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    fingerprint        TEXT NOT NULL UNIQUE,
    public_key         TEXT NOT NULL,
    comment            TEXT NOT NULL DEFAULT '',
    created_at         TEXT NOT NULL,
    expires_at         TEXT,
    sso_freshness_days INTEGER NOT NULL DEFAULT 0,
    last_used_at       TEXT
);
CREATE INDEX ssh_keys_user ON ssh_keys(user_id);

CREATE TABLE user_certs (
    serial          INTEGER PRIMARY KEY,
    user_id         TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    key_fingerprint TEXT NOT NULL,
    valid_after     TEXT NOT NULL,
    valid_before    TEXT NOT NULL,
    created_at      TEXT NOT NULL,
    revoked_at      TEXT
);
CREATE INDEX user_certs_user ON user_certs(user_id);

CREATE TABLE groups (
    id      TEXT PRIMARY KEY,
    name    TEXT NOT NULL UNIQUE COLLATE NOCASE,
    source  TEXT NOT NULL DEFAULT 'local' CHECK (source IN ('local','idp')),
    idp_ref TEXT NOT NULL DEFAULT ''
);

CREATE TABLE group_members (
    group_id TEXT NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    user_id  TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    PRIMARY KEY (group_id, user_id)
);
CREATE INDEX group_members_user ON group_members(user_id);

CREATE TABLE roles (
    id      TEXT PRIMARY KEY,
    name    TEXT NOT NULL UNIQUE,
    builtin INTEGER NOT NULL DEFAULT 0
);
INSERT INTO roles (id, name, builtin) VALUES ('r_admin','admin',1), ('r_auditor','auditor',1), ('r_user','user',1);

CREATE TABLE role_bindings (
    role_id      TEXT NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    subject_kind TEXT NOT NULL CHECK (subject_kind IN ('user','group')),
    subject_id   TEXT NOT NULL,
    PRIMARY KEY (role_id, subject_kind, subject_id)
);

CREATE TABLE targets (
    id                TEXT PRIMARY KEY,
    name              TEXT NOT NULL UNIQUE COLLATE NOCASE,
    address           TEXT NOT NULL,
    port              INTEGER NOT NULL DEFAULT 22,
    tags_json         TEXT NOT NULL DEFAULT '{}',
    auth              TEXT NOT NULL DEFAULT 'ferret-ca' CHECK (auth IN ('ferret-ca','key','password')),
    secret_enc        BLOB,
    host_key_pins     TEXT NOT NULL DEFAULT '[]',
    host_ca           TEXT NOT NULL DEFAULT '',
    description       TEXT NOT NULL DEFAULT '',
    enabled           INTEGER NOT NULL DEFAULT 1,
    managed_by        TEXT NOT NULL DEFAULT 'ui',
    created_at        TEXT NOT NULL,
    updated_at        TEXT NOT NULL
);

CREATE TABLE policies (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL UNIQUE,
    body_json   TEXT NOT NULL,           -- core.Policy without id/managed_by/timestamps
    enabled     INTEGER NOT NULL DEFAULT 1,
    managed_by  TEXT NOT NULL DEFAULT 'ui',
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);

CREATE TABLE access_requests (
    id          TEXT PRIMARY KEY,
    user_id     TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    target_id   TEXT NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    login       TEXT NOT NULL,
    reason      TEXT NOT NULL,
    duration_s  INTEGER NOT NULL,
    policy      TEXT NOT NULL DEFAULT '',
    status      TEXT NOT NULL,
    approvals   TEXT NOT NULL DEFAULT '[]',
    required    INTEGER NOT NULL DEFAULT 1,
    created_at  TEXT NOT NULL,
    decided_at  TEXT,
    grant_id    TEXT NOT NULL DEFAULT ''
);
CREATE INDEX access_requests_status ON access_requests(status);

CREATE TABLE grants (
    id          TEXT PRIMARY KEY,
    user_id     TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    target_id   TEXT NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    login       TEXT NOT NULL,
    valid_from  TEXT NOT NULL,
    valid_until TEXT NOT NULL,
    source      TEXT NOT NULL,
    request_id  TEXT NOT NULL DEFAULT '',
    revoked_at  TEXT
);
CREATE INDEX grants_lookup ON grants(user_id, target_id);

CREATE TABLE tickets (
    id          TEXT PRIMARY KEY,
    secret_hash TEXT NOT NULL UNIQUE,
    target_id   TEXT NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    login       TEXT NOT NULL,
    label       TEXT NOT NULL DEFAULT '',
    valid_until TEXT NOT NULL,
    uses_left   INTEGER NOT NULL,
    created_by  TEXT NOT NULL,
    created_at  TEXT NOT NULL
);

CREATE TABLE sessions (
    id             TEXT PRIMARY KEY,
    user_id        TEXT NOT NULL DEFAULT '',
    user_name      TEXT NOT NULL DEFAULT '',
    target_id      TEXT NOT NULL DEFAULT '',
    target_name    TEXT NOT NULL,
    login          TEXT NOT NULL,
    client_ip      TEXT NOT NULL,
    client_version TEXT NOT NULL DEFAULT '',
    via            TEXT NOT NULL,
    policy         TEXT NOT NULL DEFAULT '',
    started_at     TEXT NOT NULL,
    ended_at       TEXT,
    end_reason     TEXT NOT NULL DEFAULT '',
    recording_id   TEXT NOT NULL DEFAULT ''
);
CREATE INDEX sessions_started ON sessions(started_at);
CREATE INDEX sessions_user ON sessions(user_id);
CREATE INDEX sessions_target ON sessions(target_name);

CREATE TABLE api_tokens (
    id           TEXT PRIMARY KEY,
    user_id      TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name         TEXT NOT NULL,
    hash         TEXT NOT NULL UNIQUE,
    scopes       TEXT NOT NULL DEFAULT '[]',
    created_at   TEXT NOT NULL,
    expires_at   TEXT,
    last_used_at TEXT
);

CREATE TABLE settings (
    key        TEXT PRIMARY KEY,
    value_json TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE web_sessions (
    id_hash      TEXT PRIMARY KEY,         -- sha256 of the cookie value
    user_id      TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    identity     TEXT NOT NULL,            -- core.Identity JSON at login
    csrf         TEXT NOT NULL,
    refresh_enc  BLOB,                     -- encrypted OIDC refresh token
    provider     TEXT NOT NULL DEFAULT '',
    oidc_sid     TEXT NOT NULL DEFAULT '',
    created_at   TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    auth_time    TEXT NOT NULL,
    expires_at   TEXT NOT NULL,
    ip           TEXT NOT NULL DEFAULT '',
    user_agent   TEXT NOT NULL DEFAULT ''
);
CREATE INDEX web_sessions_user ON web_sessions(user_id);
