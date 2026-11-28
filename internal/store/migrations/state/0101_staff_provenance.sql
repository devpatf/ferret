-- api stream: provenance of accounts for the dual-control "different person" rule (H2).
-- created_by: id of the user who created the account ('' = setup, SSO provisioning or unknown).
-- role_granted_by: comma separated ids of everyone who ever granted the account a staff role
-- (admin/auditor), directly or via a group.
ALTER TABLE users ADD COLUMN created_by TEXT NOT NULL DEFAULT '';
ALTER TABLE users ADD COLUMN role_granted_by TEXT NOT NULL DEFAULT '';
