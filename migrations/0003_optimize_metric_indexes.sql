-- Optimize D1 read efficiency for 1-minute alert evaluation and 15-minute retention pruning.

-- Covering index for account-wide alert evaluation queries (where app_id IS NULL):
-- WHERE organization_id = ? AND cf_account_record_id = ? AND resource_type = ? AND metric_name IN (...) AND bucket_ts >= ?
CREATE INDEX IF NOT EXISTS idx_metric_points_alert_window
  ON metric_points(organization_id, cf_account_record_id, resource_type, metric_name, bucket_ts, resource_id, app_id, metric_value);

-- Fast retention pruning indexes (DELETE FROM ... WHERE bucket_ts < ?)
CREATE INDEX IF NOT EXISTS idx_metric_points_bucket_ts ON metric_points(bucket_ts);
CREATE INDEX IF NOT EXISTS idx_poll_runs_bucket_ts ON poll_runs(bucket_ts);
CREATE INDEX IF NOT EXISTS idx_d1_slow_queries_bucket_ts ON d1_slow_queries(bucket_ts);

-- Fast lookups for active resources by account & type (used by storage alerts)
CREATE INDEX IF NOT EXISTS idx_resources_acct_type_status
  ON discovered_resources(cf_account_record_id, resource_type, status);

-- Fast open-alert lookups per rule/account and per application
CREATE INDEX IF NOT EXISTS idx_alert_events_rule_acct_status
  ON alert_events(rule_id, cf_account_record_id, status);
CREATE INDEX IF NOT EXISTS idx_alert_events_app_status
  ON alert_events(app_id, status);
