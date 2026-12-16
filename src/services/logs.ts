/**
 * Pull-Only On-Demand Application Logs Service (Cloudflare Workers Observability API).
 * Raw logs are never stored in D1; they are queried directly from Cloudflare on demand.
 */
import {
  CloudflareClient,
  type NormalizedLogEvent,
  type ObservabilityFilter,
} from '../cloudflare/client';
import { decryptSecret } from '../crypto/tokenCrypto';
import { mapCloudflareAccountWithSecret } from '../db/mappers';
import type { Env } from '../types';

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

export interface LiveLogsResponse {
  available: boolean;
  reason?: string;
  permission_missing?: boolean;
  error?: string;
  app_name?: string;
  script_name?: string;
  timeframe: LogTimeframeKey;
  level: LogLevelFilter;
  events: NormalizedLogEvent[];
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
 * On-demand pull-only proxy to Cloudflare Workers Observability logs for a single application.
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
      app_name: appRow.name,
      timeframe,
      level,
      events: [],
    };
  }

  const acctRow = await db
    .prepare(`SELECT * FROM cloudflare_accounts WHERE id = ? AND organization_id = ?`)
    .bind(appRow.cf_account_record_id, organizationId)
    .first<Record<string, unknown>>();

  if (!acctRow) {
    return {
      available: false,
      reason: 'Linked Cloudflare account not found.',
      app_name: appRow.name,
      script_name: appRow.script_name,
      timeframe,
      level,
      events: [],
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
      app_name: appRow.name,
      script_name: appRow.script_name,
      timeframe,
      level,
      events: [],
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
      app_name: appRow.name,
      script_name: appRow.script_name,
      timeframe,
      level,
      events: [],
    };
  }

  return {
    available: true,
    app_name: appRow.name,
    script_name: appRow.script_name,
    timeframe,
    level,
    events: res.events,
  };
}
