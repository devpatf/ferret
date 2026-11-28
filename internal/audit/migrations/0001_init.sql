-- Ferret audit database (audit.db). Owned by internal/audit. See docs/audit-format.md.
-- Timestamps are fixed-width RFC 3339 UTC text (sortable). The authoritative content of an event is
-- the canonical JSON in events.body; the other columns are derived indexes for queries.

CREATE TABLE meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE events (
    seq        INTEGER PRIMARY KEY,
    id         TEXT NOT NULL UNIQUE,
    ts         TEXT NOT NULL,
    day        TEXT NOT NULL,            -- retention segment (UTC date of ts)
    type       TEXT NOT NULL,
    severity   TEXT NOT NULL,
    actor_id   TEXT NOT NULL DEFAULT '',
    actor_name TEXT NOT NULL DEFAULT '',
    subj_id    TEXT NOT NULL DEFAULT '',
    subj_name  TEXT NOT NULL DEFAULT '',
    session    TEXT NOT NULL DEFAULT '',
    outcome    TEXT NOT NULL DEFAULT '',
    epoch      INTEGER NOT NULL,
    hash       TEXT NOT NULL,
    body       TEXT NOT NULL             -- JCS of the full event (including hash and seal)
);
CREATE INDEX events_ts ON events(ts);
CREATE INDEX events_day ON events(day);
CREATE INDEX events_type ON events(type, seq);
CREATE INDEX events_session ON events(session, seq);
CREATE INDEX events_actor ON events(actor_id, seq);
CREATE INDEX events_subj ON events(subj_id, seq);

-- Checkpoints are never deleted. tsa_* may be filled in once (asynchronously) after creation.
CREATE TABLE checkpoints (
    seq        INTEGER PRIMARY KEY,      -- chain position covered
    hash       TEXT NOT NULL,
    ts         TEXT NOT NULL,
    epoch      INTEGER NOT NULL,
    key_id     TEXT NOT NULL,
    payload    TEXT NOT NULL,            -- exact signed JSON (JCS)
    signature  TEXT NOT NULL,            -- base64 Ed25519 signature
    event_seq  INTEGER NOT NULL,         -- seq of the audit.checkpoint event announcing it
    tsa_state  TEXT NOT NULL DEFAULT 'none' CHECK (tsa_state IN ('none','pending','done','failed')),
    tsa_url    TEXT,
    tsa_time   TEXT,
    tsa_token  TEXT                      -- base64 DER TimeStampToken
);

-- Public audit signing keys (the private key lives encrypted in ferret.db settings).
CREATE TABLE signing_keys (
    key_id      TEXT PRIMARY KEY,
    public      TEXT NOT NULL,           -- base64 Ed25519 public key
    created_at  TEXT NOT NULL,
    prev_key_id TEXT NOT NULL DEFAULT '',
    endorsement TEXT NOT NULL DEFAULT '', -- base64 signature of the previous key over the rotation statement
    statement   TEXT NOT NULL DEFAULT '', -- exact signed rotation statement (JCS)
    event_seq   INTEGER NOT NULL DEFAULT 0
);

-- Outbox: the events table is the queue; each sink keeps a cursor.
CREATE TABLE sink_cursors (
    sink_id       TEXT PRIMARY KEY,
    delivered_seq INTEGER NOT NULL DEFAULT 0,
    delivered_at  TEXT,
    last_error    TEXT NOT NULL DEFAULT '',
    last_attempt  TEXT,
    failures      INTEGER NOT NULL DEFAULT 0,
    lagging       INTEGER NOT NULL DEFAULT 0
);

-- A row in retention_unlock exists only inside the retention transaction; the triggers below only
-- permit deleting events while it is present (defence in depth against bugs, not against root).
CREATE TABLE retention_unlock (
    id INTEGER PRIMARY KEY CHECK (id = 1)
);

CREATE TRIGGER events_no_update BEFORE UPDATE ON events
BEGIN
    SELECT RAISE(ABORT, 'audit events are append-only');
END;

CREATE TRIGGER events_no_delete BEFORE DELETE ON events
WHEN NOT EXISTS (SELECT 1 FROM retention_unlock)
BEGIN
    SELECT RAISE(ABORT, 'audit events can only be removed by retention');
END;

CREATE TRIGGER checkpoints_no_delete BEFORE DELETE ON checkpoints
BEGIN
    SELECT RAISE(ABORT, 'checkpoints are never deleted');
END;

CREATE TRIGGER checkpoints_update_tsa_only BEFORE UPDATE ON checkpoints
WHEN OLD.seq IS NOT NEW.seq OR OLD.hash IS NOT NEW.hash OR OLD.ts IS NOT NEW.ts
  OR OLD.epoch IS NOT NEW.epoch OR OLD.key_id IS NOT NEW.key_id OR OLD.payload IS NOT NEW.payload
  OR OLD.signature IS NOT NEW.signature OR OLD.event_seq IS NOT NEW.event_seq
  OR OLD.tsa_state NOT IN ('none','pending')
BEGIN
    SELECT RAISE(ABORT, 'checkpoints are immutable');
END;

CREATE TRIGGER signing_keys_no_update BEFORE UPDATE ON signing_keys
BEGIN
    SELECT RAISE(ABORT, 'signing keys are immutable');
END;

CREATE TRIGGER signing_keys_no_delete BEFORE DELETE ON signing_keys
BEGIN
    SELECT RAISE(ABORT, 'signing keys are never deleted');
END;
