-- Short-TTL (5m) cache for per-application AI telemetry summaries so repeated
-- dashboard views don't re-invoke Workers AI unnecessarily.

CREATE TABLE IF NOT EXISTS dashboard_ai_summaries (
  app_id TEXT NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  timeframe TEXT NOT NULL,
  status TEXT NOT NULL,
  headline TEXT NOT NULL,
  summary TEXT NOT NULL,
  insights_json TEXT NOT NULL DEFAULT '[]',
  model TEXT NOT NULL,
  source TEXT NOT NULL DEFAULT 'workers_ai',
  generated_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  PRIMARY KEY (app_id, timeframe)
);

CREATE INDEX IF NOT EXISTS idx_dashboard_ai_summaries_org ON dashboard_ai_summaries(organization_id);
