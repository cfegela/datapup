-- Deduplicated hourly Worker exception & error summaries (pull-only via Cloudflare Workers Observability API).
-- Raw high-volume logs are NEVER persisted in D1; they are queried on-demand.

CREATE TABLE IF NOT EXISTS worker_error_groups (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  cf_account_record_id TEXT NOT NULL REFERENCES cloudflare_accounts(id) ON DELETE CASCADE,
  app_id TEXT NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
  script_name TEXT NOT NULL,
  fingerprint TEXT NOT NULL,
  level TEXT NOT NULL DEFAULT 'error',
  outcome TEXT,
  message TEXT NOT NULL,
  sample_url TEXT,
  sample_status INTEGER,
  sample_request_id TEXT,
  sample_json TEXT,
  occurrence_count INTEGER NOT NULL DEFAULT 1,
  bucket_ts INTEGER NOT NULL,
  first_seen_at TEXT NOT NULL,
  last_seen_at TEXT NOT NULL,
  UNIQUE(cf_account_record_id, script_name, fingerprint, bucket_ts)
);

CREATE INDEX IF NOT EXISTS idx_worker_error_groups_app
  ON worker_error_groups(organization_id, app_id, bucket_ts DESC);
CREATE INDEX IF NOT EXISTS idx_worker_error_groups_prune
  ON worker_error_groups(bucket_ts);
