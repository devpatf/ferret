-- api stream (L4): the `cli` scope is only issued by `ferret login` (8 h). Long-lived tokens with
-- that scope minted earlier via /me/tokens are revoked.
DELETE FROM api_tokens WHERE scopes LIKE '%"cli"%'
  AND (expires_at IS NULL OR julianday(expires_at) - julianday(created_at) > 0.34);
