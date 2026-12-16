import type {
  AlertEvent,
  AlertEventStatus,
  AlertRule,
  AlertSeverity,
  Application,
  CloudflareAccount,
  CloudflareAccountWithSecret,
  DiscoveredResource,
  LifecycleStatus,
  MatchConfidence,
  Organization,
  ResourceType,
  TokenStatus,
  User,
  UserRole,
  Webhook,
  WebhookFormat,
} from '../types';
import { safeJsonParse } from '../utils/validation';

export function mapUser(row: Record<string, unknown>, includePasswordHash = false): User {
  const user: User = {
    id: String(row.id),
    email: String(row.email),
    role: String(row.role) as UserRole,
    first_name: String(row.first_name),
    last_name: String(row.last_name),
    is_active: Boolean(row.is_active),
    must_change_password: Boolean(row.must_change_password),
    organization_id: row.organization_id ? String(row.organization_id) : null,
    created_at: String(row.created_at),
    updated_at: String(row.updated_at),
  };
  if (includePasswordHash && row.password_hash !== undefined) {
    user.password_hash = String(row.password_hash);
  }
  return user;
}

export function mapOrganization(row: Record<string, unknown>): Organization {
  const org: Organization = {
    id: String(row.id),
    name: String(row.name),
    description: row.description ? String(row.description) : '',
    created_at: String(row.created_at),
    updated_at: String(row.updated_at),
  };
  if (row.user_count !== undefined) org.user_count = Number(row.user_count);
  if (row.account_count !== undefined) org.account_count = Number(row.account_count);
  if (row.app_count !== undefined) org.app_count = Number(row.app_count);
  return org;
}

export function mapCloudflareAccount(row: Record<string, unknown>): CloudflareAccount {
  const acct: CloudflareAccount = {
    id: String(row.id),
    organization_id: String(row.organization_id),
    name: String(row.name),
    cf_account_id: String(row.cf_account_id),
    token_status: (String(row.token_status || 'valid') as TokenStatus),
    permissions: safeJsonParse<Record<string, boolean>>(row.permissions_json, {}),
    last_verified_at: row.last_verified_at ? String(row.last_verified_at) : null,
    last_discovered_at: row.last_discovered_at ? String(row.last_discovered_at) : null,
    last_fast_poll_at: row.last_fast_poll_at ? String(row.last_fast_poll_at) : null,
    last_slow_poll_at: row.last_slow_poll_at ? String(row.last_slow_poll_at) : null,
    last_error: row.last_error ? String(row.last_error) : null,
    is_enabled: Boolean(row.is_enabled),
    created_at: String(row.created_at),
    updated_at: String(row.updated_at),
  };
  if (row.app_count !== undefined) acct.app_count = Number(row.app_count);
  if (row.resource_count !== undefined) acct.resource_count = Number(row.resource_count);
  return acct;
}

export function mapCloudflareAccountWithSecret(
  row: Record<string, unknown>
): CloudflareAccountWithSecret {
  return {
    ...mapCloudflareAccount(row),
    encrypted_token: String(row.encrypted_token),
    token_iv: String(row.token_iv),
  };
}

export function mapApplication(row: Record<string, unknown>): Application {
  const app: Application = {
    id: String(row.id),
    organization_id: String(row.organization_id),
    cf_account_record_id: String(row.cf_account_record_id),
    name: String(row.name),
    script_name: String(row.script_name),
    is_shared_bucket: Boolean(row.is_shared_bucket),
    status: String(row.status || 'active') as LifecycleStatus,
    routes: safeJsonParse<string[]>(row.routes_json, []),
    custom_domains: safeJsonParse<string[]>(row.custom_domains_json, []),
    cf_created_at: row.cf_created_at ? String(row.cf_created_at) : null,
    cf_modified_at: row.cf_modified_at ? String(row.cf_modified_at) : null,
    last_seen_at: String(row.last_seen_at),
    created_at: String(row.created_at),
    updated_at: String(row.updated_at),
  };
  if (row.account_name !== undefined) app.account_name = String(row.account_name);
  if (row.cf_account_id !== undefined) app.cf_account_id = String(row.cf_account_id);
  if (row.firing_alerts !== undefined) app.firing_alerts = Number(row.firing_alerts);
  return app;
}

export function mapResource(row: Record<string, unknown>): DiscoveredResource {
  return {
    id: String(row.id),
    organization_id: String(row.organization_id),
    cf_account_record_id: String(row.cf_account_record_id),
    app_id: row.app_id ? String(row.app_id) : null,
    resource_type: String(row.resource_type) as ResourceType,
    resource_id: String(row.resource_id),
    resource_name: String(row.resource_name),
    binding_name: row.binding_name ? String(row.binding_name) : null,
    match_confidence: String(row.match_confidence || 'low') as MatchConfidence,
    metadata: safeJsonParse<Record<string, unknown>>(row.metadata_json, {}),
    status: String(row.status || 'active') as LifecycleStatus,
    last_seen_at: String(row.last_seen_at),
    created_at: String(row.created_at),
    updated_at: String(row.updated_at),
  };
}

export function mapAlertRule(row: Record<string, unknown>): AlertRule {
  return {
    id: String(row.id),
    organization_id: String(row.organization_id),
    cf_account_record_id: row.cf_account_record_id ? String(row.cf_account_record_id) : null,
    app_id: row.app_id ? String(row.app_id) : null,
    rule_key: String(row.rule_key),
    name: String(row.name),
    description: row.description ? String(row.description) : '',
    metric_target: String(row.metric_target),
    threshold_value: Number(row.threshold_value),
    window_minutes: Number(row.window_minutes),
    severity: String(row.severity) as AlertSeverity,
    is_enabled: Boolean(row.is_enabled),
    config: safeJsonParse<Record<string, unknown>>(row.config_json, {}),
    created_at: String(row.created_at),
    updated_at: String(row.updated_at),
  };
}

export function mapAlertEvent(row: Record<string, unknown>): AlertEvent {
  const event: AlertEvent = {
    id: String(row.id),
    organization_id: String(row.organization_id),
    cf_account_record_id: String(row.cf_account_record_id),
    app_id: row.app_id ? String(row.app_id) : null,
    rule_id: String(row.rule_id),
    rule_key: String(row.rule_key),
    resource_type: String(row.resource_type),
    resource_id: String(row.resource_id),
    severity: String(row.severity) as AlertSeverity,
    status: String(row.status) as AlertEventStatus,
    summary: String(row.summary),
    details: safeJsonParse<Record<string, unknown>>(row.details_json, {}),
    metric_value: Number(row.metric_value),
    threshold_value: Number(row.threshold_value),
    triggered_at: String(row.triggered_at),
    acknowledged_at: row.acknowledged_at ? String(row.acknowledged_at) : null,
    acknowledged_by: row.acknowledged_by ? String(row.acknowledged_by) : null,
    resolved_at: row.resolved_at ? String(row.resolved_at) : null,
    last_notified_at: row.last_notified_at ? String(row.last_notified_at) : null,
  };
  if (row.app_name !== undefined) event.app_name = row.app_name ? String(row.app_name) : null;
  if (row.account_name !== undefined) event.account_name = row.account_name ? String(row.account_name) : null;
  if (row.rule_name !== undefined) event.rule_name = String(row.rule_name);
  return event;
}

export function mapWebhook(row: Record<string, unknown>): Webhook {
  return {
    id: String(row.id),
    organization_id: String(row.organization_id),
    name: String(row.name),
    url: String(row.url),
    format: String(row.format || 'generic') as WebhookFormat,
    has_secret: Boolean(row.secret_encrypted),
    min_severity: String(row.min_severity || 'medium') as AlertSeverity,
    is_enabled: Boolean(row.is_enabled),
    last_status_code: row.last_status_code !== null && row.last_status_code !== undefined ? Number(row.last_status_code) : null,
    last_error: row.last_error ? String(row.last_error) : null,
    last_triggered_at: row.last_triggered_at ? String(row.last_triggered_at) : null,
    created_at: String(row.created_at),
    updated_at: String(row.updated_at),
  };
}
