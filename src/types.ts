export interface Env {
  DB: D1Database;
  ASSETS?: Fetcher;
  AI?: Ai;
  ENVIRONMENT: string;
  JWT_ACCESS_SECRET: string;
  JWT_ACCESS_EXPIRY_MIN?: string;
  JWT_REFRESH_EXPIRY_DAY?: string;
  TOKEN_ENCRYPTION_KEY: string;
}

export type UserRole = 'system_admin' | 'org_admin' | 'user';

export const USER_ROLES: readonly UserRole[] = ['system_admin', 'org_admin', 'user'];

export interface AuthUser {
  userId: string;
  email: string;
  role: UserRole;
  organizationId: string | null;
}

export interface Variables {
  requestId: string;
  user?: AuthUser;
}

export interface AppContext {
  Bindings: Env;
  Variables: Variables;
}

export interface User {
  id: string;
  email: string;
  password_hash?: string;
  role: UserRole;
  first_name: string;
  last_name: string;
  is_active: boolean;
  must_change_password: boolean;
  organization_id: string | null;
  created_at: string;
  updated_at: string;
}

export interface Organization {
  id: string;
  name: string;
  description: string;
  user_count?: number;
  account_count?: number;
  app_count?: number;
  created_at: string;
  updated_at: string;
}

export type TokenStatus = 'valid' | 'invalid' | 'error';

export interface CloudflareAccount {
  id: string;
  organization_id: string;
  name: string;
  cf_account_id: string;
  token_status: TokenStatus;
  permissions: Record<string, boolean>;
  last_verified_at: string | null;
  last_discovered_at: string | null;
  last_fast_poll_at: string | null;
  last_slow_poll_at: string | null;
  last_error: string | null;
  is_enabled: boolean;
  app_count?: number;
  resource_count?: number;
  created_at: string;
  updated_at: string;
}

export interface CloudflareAccountWithSecret extends CloudflareAccount {
  encrypted_token: string;
  token_iv: string;
}

export type ResourceType = 'worker' | 'd1' | 'r2' | 'durable_object' | 'ai' | 'zone';
export type MatchConfidence = 'high' | 'medium' | 'low' | 'manual';
export type LifecycleStatus = 'active' | 'archived';

export interface Application {
  id: string;
  organization_id: string;
  cf_account_record_id: string;
  account_name?: string;
  cf_account_id?: string;
  name: string;
  script_name: string;
  is_shared_bucket: boolean;
  status: LifecycleStatus;
  routes: string[];
  custom_domains: string[];
  cf_created_at: string | null;
  cf_modified_at: string | null;
  last_seen_at: string;
  created_at: string;
  updated_at: string;
  resource_counts?: Record<string, number>;
  firing_alerts?: number;
}

export interface DiscoveredResource {
  id: string;
  organization_id: string;
  cf_account_record_id: string;
  app_id: string | null;
  resource_type: ResourceType;
  resource_id: string;
  resource_name: string;
  binding_name: string | null;
  match_confidence: MatchConfidence;
  metadata: Record<string, unknown>;
  status: LifecycleStatus;
  last_seen_at: string;
  created_at: string;
  updated_at: string;
}

export type AlertSeverity = 'critical' | 'high' | 'medium' | 'low';
export type AlertEventStatus = 'firing' | 'acknowledged' | 'resolved';

export interface AlertRule {
  id: string;
  organization_id: string;
  cf_account_record_id: string | null;
  app_id: string | null;
  rule_key: string;
  name: string;
  description: string;
  metric_target: string;
  threshold_value: number;
  window_minutes: number;
  severity: AlertSeverity;
  is_enabled: boolean;
  config: Record<string, unknown>;
  created_at: string;
  updated_at: string;
}

export interface AlertEvent {
  id: string;
  organization_id: string;
  cf_account_record_id: string;
  app_id: string | null;
  app_name?: string | null;
  account_name?: string | null;
  rule_id: string;
  rule_key: string;
  rule_name?: string;
  resource_type: string;
  resource_id: string;
  severity: AlertSeverity;
  status: AlertEventStatus;
  summary: string;
  details: Record<string, unknown>;
  metric_value: number;
  threshold_value: number;
  triggered_at: string;
  acknowledged_at: string | null;
  acknowledged_by: string | null;
  resolved_at: string | null;
  last_notified_at: string | null;
}

export type WebhookFormat = 'generic' | 'slack' | 'discord';

export interface Webhook {
  id: string;
  organization_id: string;
  name: string;
  url: string;
  format: WebhookFormat;
  has_secret: boolean;
  min_severity: AlertSeverity;
  is_enabled: boolean;
  last_status_code: number | null;
  last_error: string | null;
  last_triggered_at: string | null;
  created_at: string;
  updated_at: string;
}
