PRAGMA foreign_keys = ON;

-- One-time authorization codes issued after an employee has authenticated.
-- Store only hashes of opaque secrets; never persist browser-visible tokens.
CREATE TABLE IF NOT EXISTS cms_oauth_codes (
  code_hash TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES cms_users(id) ON DELETE CASCADE,
  client_id TEXT NOT NULL,
  redirect_uri TEXT NOT NULL,
  code_challenge TEXT NOT NULL,
  code_challenge_method TEXT NOT NULL CHECK (code_challenge_method = 'S256'),
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  consumed_at INTEGER
);

CREATE INDEX IF NOT EXISTS idx_cms_oauth_codes_expires_at
  ON cms_oauth_codes(expires_at);

-- Short-lived opaque access tokens used by Decap's Git Gateway requests.
CREATE TABLE IF NOT EXISTS cms_access_tokens (
  token_hash TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES cms_users(id) ON DELETE CASCADE,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  revoked_at INTEGER
);

CREATE INDEX IF NOT EXISTS idx_cms_access_tokens_user_id
  ON cms_access_tokens(user_id);
CREATE INDEX IF NOT EXISTS idx_cms_access_tokens_expires_at
  ON cms_access_tokens(expires_at);
