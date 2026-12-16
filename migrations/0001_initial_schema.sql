-- Datapup.io initial D1 (SQLite) schema
-- Multi-tenant Organizations + Cloudflare Pull-Only Telemetry & Auto-Discovery

PRAGMA foreign_keys = ON;

-- ---------------------------------------------------------------------------
-- 1. Multi-Tenant Auth (Organizations, Users, Refresh Tokens, Invites)
-- ---------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS organizations (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE INDEX IF NOT EXISTS idx_organizations_name ON organizations(name);

CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    email TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('system_admin', 'org_admin', 'user')),
    first_name TEXT NOT NULL,
    last_name TEXT NOT NULL,
    is_active INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
    must_change_password INTEGER NOT NULL DEFAULT 0 CHECK (must_change_password IN (0, 1)),
    organization_id TEXT REFERENCES organizations(id) ON DELETE CASCADE,
    deleted_at TEXT,
    failed_login_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until TEXT,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE INDEX IF NOT EXISTS idx_users_email ON users(email);
CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email_lower ON users(lower(email));
CREATE INDEX IF NOT EXISTS idx_users_organization_id ON users(organization_id);

CREATE TABLE IF NOT EXISTS refresh_tokens (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    revoked_at TEXT,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE INDEX IF NOT EXISTS idx_refresh_tokens_user_id ON refresh_tokens(user_id);
CREATE INDEX IF NOT EXISTS idx_refresh_tokens_token_hash ON refresh_tokens(token_hash);

CREATE TABLE IF NOT EXISTS org_invites (
    id TEXT PRIMARY KEY,
    code_hash TEXT UNIQUE NOT NULL,
    note TEXT NOT NULL DEFAULT '',
    created_by TEXT REFERENCES users(id) ON DELETE SET NULL,
    expires_at TEXT NOT NULL,
    redeemed_at TEXT,
    redeemed_by_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
    organization_id TEXT REFERENCES organizations(id) ON DELETE SET NULL,
    revoked_at TEXT,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE INDEX IF NOT EXISTS idx_org_invites_code_hash ON org_invites(code_hash);

-- ---------------------------------------------------------------------------
-- 2. Linked Cloudflare Accounts (AES-256-GCM encrypted read-only API tokens)
-- ---------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS cloudflare_accounts (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    cf_account_id TEXT NOT NULL,
    encrypted_token TEXT NOT NULL,
    token_iv TEXT NOT NULL,
    token_status TEXT NOT NULL DEFAULT 'valid' CHECK (token_status IN ('valid', 'invalid', 'error')),
    permissions_json TEXT NOT NULL DEFAULT '{}',
    last_verified_at TEXT,
    last_discovered_at TEXT,
    last_fast_poll_at TEXT,
    last_slow_poll_at TEXT,
    last_error TEXT,
    is_enabled INTEGER NOT NULL DEFAULT 1 CHECK (is_enabled IN (0, 1)),
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    UNIQUE (organization_id, cf_account_id)
);

CREATE INDEX IF NOT EXISTS idx_cf_accounts_org ON cloudflare_accounts(organization_id);

-- ---------------------------------------------------------------------------
-- 3. Auto-Discovered Applications & Topology Resources
-- ---------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS applications (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    cf_account_record_id TEXT NOT NULL REFERENCES cloudflare_accounts(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    script_name TEXT NOT NULL,
    is_shared_bucket INTEGER NOT NULL DEFAULT 0 CHECK (is_shared_bucket IN (0, 1)),
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'archived')),
    routes_json TEXT NOT NULL DEFAULT '[]',
    custom_domains_json TEXT NOT NULL DEFAULT '[]',
    cf_created_at TEXT,
    cf_modified_at TEXT,
    last_seen_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    UNIQUE (cf_account_record_id, script_name)
);

CREATE INDEX IF NOT EXISTS idx_applications_org ON applications(organization_id);
CREATE INDEX IF NOT EXISTS idx_applications_account ON applications(cf_account_record_id);

CREATE TABLE IF NOT EXISTS discovered_resources (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    cf_account_record_id TEXT NOT NULL REFERENCES cloudflare_accounts(id) ON DELETE CASCADE,
    app_id TEXT REFERENCES applications(id) ON DELETE SET NULL,
    resource_type TEXT NOT NULL CHECK (resource_type IN ('worker', 'd1', 'r2', 'durable_object', 'ai', 'zone')),
    resource_id TEXT NOT NULL,
    resource_name TEXT NOT NULL,
    binding_name TEXT,
    match_confidence TEXT NOT NULL DEFAULT 'low' CHECK (match_confidence IN ('high', 'medium', 'low', 'manual')),
    metadata_json TEXT NOT NULL DEFAULT '{}',
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'archived')),
    last_seen_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    UNIQUE (cf_account_record_id, resource_type, resource_id)
);

CREATE INDEX IF NOT EXISTS idx_resources_org ON discovered_resources(organization_id);
CREATE INDEX IF NOT EXISTS idx_resources_app ON discovered_resources(app_id);
CREATE INDEX IF NOT EXISTS idx_resources_account ON discovered_resources(cf_account_record_id);

-- ---------------------------------------------------------------------------
-- 4. Time-Series Telemetry & Slow D1 Queries
-- ---------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS metric_points (
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    cf_account_record_id TEXT NOT NULL REFERENCES cloudflare_accounts(id) ON DELETE CASCADE,
    account_id TEXT NOT NULL,
    app_id TEXT NOT NULL,
    resource_type TEXT NOT NULL CHECK (resource_type IN ('worker', 'd1', 'r2', 'durable_object', 'ai', 'zone')),
    resource_id TEXT NOT NULL,
    metric_name TEXT NOT NULL,
    bucket_ts INTEGER NOT NULL,
    metric_value REAL NOT NULL,
    tags_json TEXT,
    PRIMARY KEY (cf_account_record_id, resource_id, metric_name, bucket_ts)
);

CREATE INDEX IF NOT EXISTS idx_metric_points_app_ts ON metric_points(app_id, bucket_ts);
CREATE INDEX IF NOT EXISTS idx_metric_points_org_ts ON metric_points(organization_id, bucket_ts);
CREATE INDEX IF NOT EXISTS idx_metric_points_lookup ON metric_points(cf_account_record_id, app_id, resource_type, metric_name, bucket_ts);

CREATE TABLE IF NOT EXISTS d1_slow_queries (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    cf_account_record_id TEXT NOT NULL REFERENCES cloudflare_accounts(id) ON DELETE CASCADE,
    app_id TEXT NOT NULL,
    database_id TEXT NOT NULL,
    query_hash TEXT NOT NULL,
    query_text TEXT NOT NULL,
    execution_count INTEGER NOT NULL DEFAULT 0,
    rows_read INTEGER NOT NULL DEFAULT 0,
    rows_written INTEGER NOT NULL DEFAULT 0,
    avg_duration_ms REAL NOT NULL DEFAULT 0,
    max_duration_ms REAL NOT NULL DEFAULT 0,
    bucket_ts INTEGER NOT NULL,
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    UNIQUE (cf_account_record_id, database_id, query_hash, bucket_ts)
);

CREATE INDEX IF NOT EXISTS idx_d1_slow_queries_app ON d1_slow_queries(app_id, bucket_ts);

CREATE TABLE IF NOT EXISTS poll_runs (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    cf_account_record_id TEXT NOT NULL REFERENCES cloudflare_accounts(id) ON DELETE CASCADE,
    poller_type TEXT NOT NULL CHECK (poller_type IN ('fast', 'slow', 'discovery')),
    bucket_ts INTEGER NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('ok', 'partial', 'error')),
    points_written INTEGER NOT NULL DEFAULT 0,
    error_message TEXT,
    started_at TEXT NOT NULL,
    finished_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_poll_runs_acct_type_ts ON poll_runs(cf_account_record_id, poller_type, bucket_ts);

-- ---------------------------------------------------------------------------
-- 5. Alert Rules, Alert Events, and Outbound Webhooks
-- ---------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS alert_rules (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    cf_account_record_id TEXT REFERENCES cloudflare_accounts(id) ON DELETE CASCADE,
    app_id TEXT REFERENCES applications(id) ON DELETE CASCADE,
    rule_key TEXT NOT NULL,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    metric_target TEXT NOT NULL,
    threshold_value REAL NOT NULL,
    window_minutes INTEGER NOT NULL DEFAULT 5,
    severity TEXT NOT NULL DEFAULT 'medium' CHECK (severity IN ('critical', 'high', 'medium', 'low')),
    is_enabled INTEGER NOT NULL DEFAULT 1 CHECK (is_enabled IN (0, 1)),
    config_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE INDEX IF NOT EXISTS idx_alert_rules_org ON alert_rules(organization_id);
CREATE INDEX IF NOT EXISTS idx_alert_rules_account ON alert_rules(cf_account_record_id);

CREATE TABLE IF NOT EXISTS alert_events (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    cf_account_record_id TEXT NOT NULL REFERENCES cloudflare_accounts(id) ON DELETE CASCADE,
    app_id TEXT REFERENCES applications(id) ON DELETE CASCADE,
    rule_id TEXT NOT NULL REFERENCES alert_rules(id) ON DELETE CASCADE,
    rule_key TEXT NOT NULL,
    resource_type TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    severity TEXT NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low')),
    status TEXT NOT NULL DEFAULT 'firing' CHECK (status IN ('firing', 'acknowledged', 'resolved')),
    summary TEXT NOT NULL,
    details_json TEXT NOT NULL DEFAULT '{}',
    metric_value REAL NOT NULL,
    threshold_value REAL NOT NULL,
    triggered_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    acknowledged_at TEXT,
    acknowledged_by TEXT REFERENCES users(id) ON DELETE SET NULL,
    resolved_at TEXT,
    last_notified_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_alert_events_org_status ON alert_events(organization_id, status, triggered_at);
CREATE INDEX IF NOT EXISTS idx_alert_events_rule_res ON alert_events(rule_id, resource_id, status);

CREATE TABLE IF NOT EXISTS webhooks (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    url TEXT NOT NULL,
    format TEXT NOT NULL DEFAULT 'generic' CHECK (format IN ('generic', 'slack', 'discord')),
    secret_encrypted TEXT,
    secret_iv TEXT,
    min_severity TEXT NOT NULL DEFAULT 'medium' CHECK (min_severity IN ('low', 'medium', 'high', 'critical')),
    is_enabled INTEGER NOT NULL DEFAULT 1 CHECK (is_enabled IN (0, 1)),
    last_status_code INTEGER,
    last_error TEXT,
    last_triggered_at TEXT,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE INDEX IF NOT EXISTS idx_webhooks_org ON webhooks(organization_id);
