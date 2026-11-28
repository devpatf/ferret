-- api stream (auth, web sessions, dual control). Range 0100-0199.

ALTER TABLE web_sessions ADD COLUMN refreshed_at TEXT;
-- flags: comma separated session restrictions, e.g. "enroll" (MFA enrollment only).
ALTER TABLE web_sessions ADD COLUMN flags TEXT NOT NULL DEFAULT '';
CREATE INDEX web_sessions_oidc ON web_sessions(provider, oidc_sid);

-- Roles granted to a user by an IdP role_map (synchronised on every SSO login). Bindings created by
-- admins are not tracked here and therefore never removed by a sync.
CREATE TABLE idp_role_bindings (
    user_id  TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    provider TEXT NOT NULL,
    role     TEXT NOT NULL,
    PRIMARY KEY (user_id, provider, role)
);

-- Four-eyes proposals for gated settings (contracts §6). The proposed value may contain secrets and
-- is stored encrypted; display_json holds the redacted before/after diff.
CREATE TABLE dual_control_proposals (
    id              TEXT PRIMARY KEY,
    key             TEXT NOT NULL,
    value_enc       BLOB NOT NULL,
    display_json    TEXT NOT NULL,
    reason          TEXT NOT NULL DEFAULT '',
    proposer_id     TEXT NOT NULL,
    proposer_name   TEXT NOT NULL,
    status          TEXT NOT NULL CHECK (status IN ('pending','approved','rejected','expired')),
    created_at      TEXT NOT NULL,
    expires_at      TEXT NOT NULL,
    decided_by      TEXT NOT NULL DEFAULT '',
    decided_by_name TEXT NOT NULL DEFAULT '',
    decided_at      TEXT,
    comment         TEXT NOT NULL DEFAULT ''
);
CREATE INDEX dual_control_status ON dual_control_proposals(status);

-- Groups maintained by `ferret apply` are read-only in the UI.
ALTER TABLE groups ADD COLUMN managed_by TEXT NOT NULL DEFAULT 'ui';
