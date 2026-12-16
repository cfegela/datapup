/**
 * Pull-Only Application Logs & Deduplicated Exception Grouping Service.
 *
 * - Live logs are queried on-demand directly from Cloudflare Workers Observability API
 *   (zero raw log storage in D1).
 * - Only deduplicated hourly error/exception fingerprints are persisted in
 *   `worker_error_groups` (14-day retention) so dashboards and alerts surface
 *   root-cause exception messages without bloating D1.
 */
import {
  CloudflareClient,
  type NormalizedLogEvent,
  type ObservabilityFilter,
} from '../cloudflare/client';
import { decryptSecret } from '../crypto/tokenCrypto';
import { mapCloudflareAccountWithSecret } from '../db/mappers';
import type { CloudflareAccountWithSecret, Env } from '../types';

export type LogTimeframeKey = '15m' | '1h' | '6h' | '24h' | '7d';
export type LogLevelFilter = 'all' | 'error' | 'warn' | 'exception';

const LOG_TIMEFRAME_SEC: Record<LogTimeframeKey, number> = {
  '15m': 15 * 60,
  '1h': 3600,
  '6h': 6 * 3600,
  '24h': 24 * 3600,
  '7d': 7 * 24 * 3600,
};

export function parseLogTimeframe(raw: string | undefined | null): LogTimeframeKey {
  if (raw === '15m' || raw === '6h' || raw === '24h' || raw === '7d') return raw;
  return '1h';
}

export function parseLogLevel(raw: string | undefined | null): LogLevelFilter {
  if (raw === 'error' || raw === 'warn' || raw === 'exception') return raw;
  return 'all';
}

export interface ErrorGroupSummary {
  fingerprint: string;
  script_name: string;
  level: string;
  outcome: string | null;
  message: string;
  sample_url: string | null;
  sample_status: number | null;
  sample_request_id: string | null;
  occurrence_count: number;
  first_seen_at: string;
  last_seen_at: string;
}

export interface LiveLogsResponse {
  available: boolean;
  reason?: string;
  permission_missing?: boolean;
  error?: string;
  script_name?: string;
  timeframe: LogTimeframeKey;
  level: LogLevelFilter;
  events: NormalizedLogEvent[];
  error_groups: ErrorGroupSummary[];
}

export interface ErrorSyncResult {
  groups_written: number;
  skipped?: boolean;
  permission_missing?: boolean;
  error?: string;
}

/**
 * Strips volatile tokens (UUIDs, hex hashes, ISO timestamps, IPs, large numbers)
 * so recurring instances of the same bug collapse into a single fingerprint.
 */
export function normalizeErrorTemplate(message: string): string {
  return message
    .trim()
    .replace(/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi, '<uuid>')
    .replace(/\b\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?\b/g, '<ts>')
    .replace(/\b\d{1,3}(?:\.\d{1,3}){3}\b/g, '<ip>')
    .replace(/\b0x[0-9a-f]+\b/gi, '<hex>')
    .replace(/\b[0-9a-f]{16,}\b/gi, '<hex>')
    .replace(/\b\d{4,}\b/g, '<n>')
    .slice(0, 300);
}

export async function computeErrorFingerprint(message: string, outcome: string | null): Promise<string> {
  const input = `${outcome || 'error'}::${normalizeErrorTemplate(message)}`;
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(input));
  return Array.from(new Uint8Array(digest).slice(0, 12), (b) => b.toString(16).padStart(2, '0')).join('');
}

function isWorkerApp(app: { is_shared_bucket: number; script_name: string }): boolean {
  return (
    !app.is_shared_bucket &&
    Boolean(app.script_name) &&
    !app.script_name.startsWith('pages:') &&
    !app.script_name.startsWith('zone:') &&
    app.script_name !== '__shared__'
  );
}

/**
 * Pulls recent error & exception events from Cloudflare Workers Observability API
 * for an account and persists only deduplicated hourly fingerprints in D1.
 * Fails softly when the account token lacks Workers Observability permission.
 */
export async function syncAccountErrorGroups(
  db: D1Database,
  env: Env,
  account: CloudflareAccountWithSecret,
  opts: { fetchFn?: typeof fetch; nowSec?: number; lookbackMinutes?: number } = {}
): Promise<ErrorSyncResult> {
  const nowSec = opts.nowSec ?? Math.floor(Date.now() / 1000);
  const lookbackSec = (opts.lookbackMinutes ?? 60) * 60;
  const fromMs = (nowSec - lookbackSec) * 1000;
  const toMs = nowSec * 1000;

  const { results: apps } = await db
    .prepare(
      `SELECT id, script_name, is_shared_bucket FROM applications
       WHERE cf_account_record_id = ? AND status = 'active'`
    )
    .bind(account.id)
    .all<{ id: string; script_name: string; is_shared_bucket: number }>();

  const appIdByScript = new Map<string, string>();
  for (const a of apps) {
    if (isWorkerApp(a)) {
      appIdByScript.set(a.script_name, a.id);
    }
  }
  if (appIdByScript.size === 0) {
    return { groups_written: 0, skipped: true };
  }

  let token: string;
  try {
    token = await decryptSecret(account.encrypted_token, account.token_iv, env.TOKEN_ENCRYPTION_KEY);
  } catch (err) {
    return {
      groups_written: 0,
      error: err instanceof Error ? err.message : 'failed to decrypt token',
    };
  }

  const client = new CloudflareClient(token, opts.fetchFn);

  // Query both console/structured errors and uncaught Worker failure outcomes
  const [errLevelRes, exceptionRes] = await Promise.all([
    client.queryObservabilityLogs(account.cf_account_id, {
      fromMs,
      toMs,
      limit: 200,
      filters: [{ key: '$metadata.level', operation: 'eq', type: 'string', value: 'error' }],
    }),
    client.queryObservabilityLogs(account.cf_account_id, {
      fromMs,
      toMs,
      limit: 200,
      filters: [{ key: '$workers.outcome', operation: 'neq', type: 'string', value: 'ok' }],
    }),
  ]);

  if (!errLevelRes.ok && !exceptionRes.ok) {
    return {
      groups_written: 0,
      skipped: Boolean(errLevelRes.permissionMissing || exceptionRes.permissionMissing),
      permission_missing: Boolean(errLevelRes.permissionMissing || exceptionRes.permissionMissing),
      error: errLevelRes.error || exceptionRes.error,
    };
  }

  // Deduplicate raw events by ID first so an event matching both queries isn't double-counted
  const seenEventIds = new Set<string>();
  const combined: NormalizedLogEvent[] = [];
  for (const ev of [...exceptionRes.events, ...errLevelRes.events]) {
    if (seenEventIds.has(ev.id)) continue;
    seenEventIds.add(ev.id);
    combined.push(ev);
  }

  // Group by (script_name, fingerprint, hourly bucket_ts)
  interface GroupAgg {
    appId: string;
    scriptName: string;
    fingerprint: string;
    level: string;
    outcome: string | null;
    message: string;
    sampleUrl: string | null;
    sampleStatus: number | null;
    sampleRequestId: string | null;
    sampleJson: string | null;
    count: number;
    bucketTs: number;
    firstSeenAt: string;
    lastSeenAt: string;
  }

  const grouped = new Map<string, GroupAgg>();

  for (const ev of combined) {
    const appId = appIdByScript.get(ev.script_name);
    if (!appId) continue;

    const bucketTs = Math.floor(ev.timestamp_ms / 1000 / 3600) * 3600;
    const fp = await computeErrorFingerprint(ev.message, ev.outcome);
    const key = `${ev.script_name}|${fp}|${bucketTs}`;

    const existing = grouped.get(key);
    if (!existing) {
      let sampleJson: string | null = null;
      try {
        sampleJson = JSON.stringify(ev.details).slice(0, 4000);
      } catch {
        sampleJson = null;
      }
      grouped.set(key, {
        appId,
        scriptName: ev.script_name,
        fingerprint: fp,
        level: ev.level,
        outcome: ev.outcome,
        message: ev.message.slice(0, 500),
        sampleUrl: ev.request_url,
        sampleStatus: ev.response_status,
        sampleRequestId: ev.request_id,
        sampleJson,
        count: 1,
        bucketTs,
        firstSeenAt: ev.timestamp,
        lastSeenAt: ev.timestamp,
      });
    } else {
      existing.count += 1;
      if (ev.timestamp < existing.firstSeenAt) existing.firstSeenAt = ev.timestamp;
      if (ev.timestamp > existing.lastSeenAt) {
        existing.lastSeenAt = ev.timestamp;
        existing.message = ev.message.slice(0, 500);
        if (ev.request_url) existing.sampleUrl = ev.request_url;
        if (ev.response_status !== null) existing.sampleStatus = ev.response_status;
        if (ev.request_id) existing.sampleRequestId = ev.request_id;
      }
    }
  }

  const rows = Array.from(grouped.values());
  if (rows.length === 0) {
    return { groups_written: 0 };
  }

  const sql = `
    INSERT INTO worker_error_groups (
      id, organization_id, cf_account_record_id, app_id, script_name,
      fingerprint, level, outcome, message, sample_url, sample_status,
      sample_request_id, sample_json, occurrence_count, bucket_ts,
      first_seen_at, last_seen_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(cf_account_record_id, script_name, fingerprint, bucket_ts)
    DO UPDATE SET
      occurrence_count = MAX(worker_error_groups.occurrence_count, excluded.occurrence_count),
      message = excluded.message,
      outcome = COALESCE(excluded.outcome, worker_error_groups.outcome),
      sample_url = COALESCE(excluded.sample_url, worker_error_groups.sample_url),
      sample_status = COALESCE(excluded.sample_status, worker_error_groups.sample_status),
      sample_request_id = COALESCE(excluded.sample_request_id, worker_error_groups.sample_request_id),
      sample_json = COALESCE(excluded.sample_json, worker_error_groups.sample_json),
      first_seen_at = MIN(worker_error_groups.first_seen_at, excluded.first_seen_at),
      last_seen_at = MAX(worker_error_groups.last_seen_at, excluded.last_seen_at)
  `;

  for (let i = 0; i < rows.length; i += 50) {
    const chunk = rows.slice(i, i + 50);
    await db.batch(
      chunk.map((g) =>
        db
          .prepare(sql)
          .bind(
            crypto.randomUUID(),
            account.organization_id,
            account.id,
            g.appId,
            g.scriptName,
            g.fingerprint,
            g.level,
            g.outcome,
            g.message,
            g.sampleUrl,
            g.sampleStatus,
            g.sampleRequestId,
            g.sampleJson,
            g.count,
            g.bucketTs,
            g.firstSeenAt,
            g.lastSeenAt
          )
      )
    );
  }

  return { groups_written: rows.length };
}

export async function getApplicationErrorGroups(
  db: D1Database,
  organizationId: string,
  appId: string,
  sinceSec: number,
  limit = 20
): Promise<ErrorGroupSummary[]> {
  const { results } = await db
    .prepare(
      `SELECT fingerprint, script_name, level,
              MAX(outcome) AS outcome,
              MAX(message) AS message,
              MAX(sample_url) AS sample_url,
              MAX(sample_status) AS sample_status,
              MAX(sample_request_id) AS sample_request_id,
              SUM(occurrence_count) AS occurrence_count,
              MIN(first_seen_at) AS first_seen_at,
              MAX(last_seen_at) AS last_seen_at
       FROM worker_error_groups
       WHERE organization_id = ? AND app_id = ? AND bucket_ts >= ?
       GROUP BY fingerprint, script_name, level
       ORDER BY occurrence_count DESC, last_seen_at DESC
       LIMIT ?`
    )
    .bind(organizationId, appId, sinceSec, limit)
    .all<{
      fingerprint: string;
      script_name: string;
      level: string;
      outcome: string | null;
      message: string;
      sample_url: string | null;
      sample_status: number | null;
      sample_request_id: string | null;
      occurrence_count: number;
      first_seen_at: string;
      last_seen_at: string;
    }>();

  return results.map((r) => ({
    fingerprint: r.fingerprint,
    script_name: r.script_name,
    level: r.level,
    outcome: r.outcome,
    message: r.message,
    sample_url: r.sample_url,
    sample_status: r.sample_status !== null ? Number(r.sample_status) : null,
    sample_request_id: r.sample_request_id,
    occurrence_count: Number(r.occurrence_count),
    first_seen_at: r.first_seen_at,
    last_seen_at: r.last_seen_at,
  }));
}

export async function getTopRecentErrorForApp(
  db: D1Database,
  organizationId: string,
  appId: string,
  nowSec = Math.floor(Date.now() / 1000)
): Promise<{ message: string; occurrence_count: number; outcome: string | null } | null> {
  const sinceSec = Math.floor((nowSec - 2 * 3600) / 3600) * 3600;
  const row = await db
    .prepare(
      `SELECT MAX(message) AS message, MAX(outcome) AS outcome, SUM(occurrence_count) AS occurrence_count
       FROM worker_error_groups
       WHERE organization_id = ? AND app_id = ? AND bucket_ts >= ?
       GROUP BY fingerprint
       ORDER BY occurrence_count DESC, MAX(last_seen_at) DESC
       LIMIT 1`
    )
    .bind(organizationId, appId, sinceSec)
    .first<{ message: string; outcome: string | null; occurrence_count: number }>();

  if (!row || !row.message) return null;
  return {
    message: row.message,
    outcome: row.outcome,
    occurrence_count: Number(row.occurrence_count),
  };
}

/**
 * On-demand pull-only proxy to Cloudflare Workers Observability logs for a single
 * application, paired with D1 grouped error summaries.
 */
export async function fetchApplicationLiveLogs(
  db: D1Database,
  env: Env,
  organizationId: string,
  appId: string,
  opts: {
    timeframe?: LogTimeframeKey;
    level?: LogLevelFilter;
    search?: string;
    limit?: number;
    nowSec?: number;
    fetchFn?: typeof fetch;
  } = {}
): Promise<LiveLogsResponse | null> {
  const timeframe = opts.timeframe ?? '1h';
  const level = opts.level ?? 'all';
  const nowSec = opts.nowSec ?? Math.floor(Date.now() / 1000);
  const durationSec = LOG_TIMEFRAME_SEC[timeframe];
  const sinceSec = Math.floor((nowSec - durationSec) / 3600) * 3600;

  const appRow = await db
    .prepare(
      `SELECT id, name, script_name, is_shared_bucket, cf_account_record_id
       FROM applications
       WHERE id = ? AND organization_id = ?`
    )
    .bind(appId, organizationId)
    .first<{
      id: string;
      name: string;
      script_name: string;
      is_shared_bucket: number;
      cf_account_record_id: string;
    }>();

  if (!appRow) return null;

  if (!isWorkerApp(appRow)) {
    return {
      available: false,
      reason: 'Live Workers Logs are only available for Cloudflare Worker applications.',
      timeframe,
      level,
      events: [],
      error_groups: [],
    };
  }

  const [acctRow, errorGroups] = await Promise.all([
    db
      .prepare(`SELECT * FROM cloudflare_accounts WHERE id = ? AND organization_id = ?`)
      .bind(appRow.cf_account_record_id, organizationId)
      .first<Record<string, unknown>>(),
    getApplicationErrorGroups(db, organizationId, appId, sinceSec, 25),
  ]);

  if (!acctRow) {
    return {
      available: false,
      reason: 'Linked Cloudflare account not found.',
      script_name: appRow.script_name,
      timeframe,
      level,
      events: [],
      error_groups: errorGroups,
    };
  }

  const account = mapCloudflareAccountWithSecret(acctRow);
  let token: string;
  try {
    token = await decryptSecret(account.encrypted_token, account.token_iv, env.TOKEN_ENCRYPTION_KEY);
  } catch {
    return {
      available: false,
      error: 'Failed to decrypt Cloudflare API token.',
      script_name: appRow.script_name,
      timeframe,
      level,
      events: [],
      error_groups: errorGroups,
    };
  }

  const filters: ObservabilityFilter[] = [];
  if (level === 'error') {
    filters.push({ key: '$metadata.level', operation: 'eq', type: 'string', value: 'error' });
  } else if (level === 'warn') {
    filters.push({ key: '$metadata.level', operation: 'eq', type: 'string', value: 'warn' });
  } else if (level === 'exception') {
    filters.push({ key: '$workers.outcome', operation: 'neq', type: 'string', value: 'ok' });
  }

  const client = new CloudflareClient(token, opts.fetchFn);
  const res = await client.queryObservabilityLogs(account.cf_account_id, {
    fromMs: (nowSec - durationSec) * 1000,
    toMs: nowSec * 1000,
    scriptName: appRow.script_name,
    filters,
    search: opts.search,
    limit: opts.limit ?? 100,
  });

  if (!res.ok) {
    return {
      available: false,
      permission_missing: res.permissionMissing,
      error: res.error,
      script_name: appRow.script_name,
      timeframe,
      level,
      events: [],
      error_groups: errorGroups,
    };
  }

  return {
    available: true,
    script_name: appRow.script_name,
    timeframe,
    level,
    events: res.events,
    error_groups: errorGroups,
  };
}
