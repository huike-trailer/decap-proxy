CREATE TABLE IF NOT EXISTS cms_audit_log (
  id TEXT PRIMARY KEY,
  actor_user_id TEXT NOT NULL REFERENCES cms_users(id),
  action TEXT NOT NULL,
  target_user_id TEXT REFERENCES cms_users(id) ON DELETE SET NULL,
  created_at INTEGER NOT NULL,
  details_json TEXT NOT NULL DEFAULT '{}'
);

CREATE INDEX IF NOT EXISTS idx_cms_audit_log_created_at
  ON cms_audit_log(created_at);
CREATE INDEX IF NOT EXISTS idx_cms_audit_log_actor_user_id
  ON cms_audit_log(actor_user_id);
