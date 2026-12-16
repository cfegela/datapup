/**
 * Pull-Only Telemetry Polling Engine (Fast 1m & Slow 15m Cadences).
 * Normalizes Cloudflare GraphQL Analytics datasets into `metric_points` with
 * ABR sampling compensation, idempotent upserts, and `poll_runs` tracking for
 * sparse-window zero-fill vs null-gap resolution.
 */
import { CloudflareClient } from '../cloudflare/client';
import {
  applyAbrScaling,
  buildFastAccountPollQuery,
  buildSlowAccountPollQuery,
  clampWindowToLimits,
  classifyR2Action,
  DEFAULT_FAST_LIMITS,
  DEFAULT_SLOW_LIMITS,
  FAST_ZONES_POLL_QUERY,
  MAX_ZONES_PER_GRAPHQL_QUERY,
  type FastDatasetKey,
  type SlowDatasetKey,
} from '../cloudflare/graphql';
import { decryptSecret } from '../crypto/tokenCrypto';
import { mapCloudflareAccountWithSecret } from '../db/mappers';
import type { CloudflareAccountWithSecret, Env, ResourceType } from '../types';
import { nowIso } from '../utils/validation';
import { runAccountDiscovery, SHARED_BUCKET_SCRIPT } from './discovery';
import { syncAccountErrorGroups } from './logs';

export interface NormalizedMetricPoint {
  organization_id: string;
  cf_account_record_id: string;
  account_id: string;
  app_id: string;
  resource_type: ResourceType;
  resource_id: string;
  metric_name: string;
  bucket_ts: number;
  metric_value: number;
  tags_json: string | null;
}

export interface PollResult {
  poller_type: 'fast' | 'slow';
  status: 'ok' | 'partial' | 'error';
  points_written: number;
  slow_queries_written?: number;
  errors: string[];
}

function toBucketTs(isoString: string | undefined, stepSec: number, fallbackTs: number): number {
  if (!isoString) return fallbackTs;
  const ms = Date.parse(isoString);
  if (Number.isNaN(ms)) return fallbackTs;
  return Math.floor(ms / 1000 / stepSec) * stepSec;
}

async function hashQuery(queryText: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(queryText));
  return Array.from(new Uint8Array(digest).slice(0, 12), (b) => b.toString(16).padStart(2, '0')).join('');
}

interface TopologyLookup {
  appIdByScript: Map<string, string>;
  appIdByResource: Map<string, string>;
  zoneIds: string[];
  hasD1: boolean;
  hasR2: boolean;
  hasDO: boolean;
  hasAI: boolean;
  sharedAppId: string | null;
  aiAppIds: string[];
  doAppIds: string[];
  nonSharedAppIds: string[];
}

async function loadTopologyLookup(
  db: D1Database,
  cfAccountRecordId: string
): Promise<TopologyLookup> {
  const [appsRes, resourcesRes] = await Promise.all([
    db
      .prepare(
        `SELECT id, script_name, is_shared_bucket FROM applications WHERE cf_account_record_id = ? AND status = 'active'`
      )
      .bind(cfAccountRecordId)
      .all<{ id: string; script_name: string; is_shared_bucket: number }>(),
    db
      .prepare(
        `SELECT resource_type, resource_id, app_id FROM discovered_resources WHERE cf_account_record_id = ? AND status = 'active'`
      )
      .bind(cfAccountRecordId)
      .all<{ resource_type: string; resource_id: string; app_id: string | null }>(),
  ]);

  const appIdByScript = new Map<string, string>();
  const nonSharedAppIds: string[] = [];
  let sharedAppId: string | null = null;
  for (const a of appsRes.results) {
    appIdByScript.set(a.script_name, a.id);
    if (a.is_shared_bucket || a.script_name === SHARED_BUCKET_SCRIPT) {
      sharedAppId = a.id;
    } else {
      nonSharedAppIds.push(a.id);
    }
  }

  const appIdByResource = new Map<string, string>();
  const zoneIds: string[] = [];
  const aiAppIds: string[] = [];
  const doAppIds: string[] = [];
  let hasD1 = false;
  let hasR2 = false;
  let hasDO = false;
  let hasAI = false;

  for (const r of resourcesRes.results) {
    if (r.app_id) {
      appIdByResource.set(`${r.resource_type}::${r.resource_id}`, r.app_id);
      if (r.resource_type === 'ai' && !aiAppIds.includes(r.app_id)) {
        aiAppIds.push(r.app_id);
      }
      if (r.resource_type === 'durable_object' && !doAppIds.includes(r.app_id)) {
        doAppIds.push(r.app_id);
      }
    }
    if (r.resource_type === 'zone') zoneIds.push(r.resource_id);
    if (r.resource_type === 'd1') hasD1 = true;
    if (r.resource_type === 'r2') hasR2 = true;
    if (r.resource_type === 'durable_object') hasDO = true;
    if (r.resource_type === 'ai') hasAI = true;
  }

  return {
    appIdByScript,
    appIdByResource,
    zoneIds,
    hasD1,
    hasR2,
    hasDO,
    hasAI,
    sharedAppId,
    aiAppIds,
    doAppIds,
    nonSharedAppIds,
  };
}

export async function upsertMetricPoints(
  db: D1Database,
  points: NormalizedMetricPoint[]
): Promise<number> {
  if (points.length === 0) return 0;

  const deduped = new Map<string, NormalizedMetricPoint>();
  for (const p of points) {
    const key = `${p.cf_account_record_id}|${p.resource_id}|${p.metric_name}|${p.bucket_ts}`;
    deduped.set(key, p);
  }

  const uniquePoints = Array.from(deduped.values());
  const sql = `
    INSERT INTO metric_points (
      organization_id, cf_account_record_id, account_id, app_id,
      resource_type, resource_id, metric_name, bucket_ts, metric_value, tags_json
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(cf_account_record_id, resource_id, metric_name, bucket_ts)
    DO UPDATE SET
      metric_value = excluded.metric_value,
      tags_json = excluded.tags_json,
      app_id = excluded.app_id
  `;

  for (let i = 0; i < uniquePoints.length; i += 50) {
    const chunk = uniquePoints.slice(i, i + 50);
    await db.batch(
      chunk.map((p) =>
        db
          .prepare(sql)
          .bind(
            p.organization_id,
            p.cf_account_record_id,
            p.account_id,
            p.app_id,
            p.resource_type,
            p.resource_id,
            p.metric_name,
            p.bucket_ts,
            p.metric_value,
            p.tags_json
          )
      )
    );
  }

  return uniquePoints.length;
}

interface FastAccountPayload {
  workersInvocationsAdaptive?: Array<{
    dimensions?: { scriptName?: string; datetimeMinute?: string };
    sum?: { requests?: number; errors?: number; subrequests?: number };
    quantiles?: {
      cpuTimeP50?: number;
      cpuTimeP99?: number;
      durationP50?: number;
      durationP99?: number;
      wallTimeP50?: number;
      wallTimeP99?: number;
    };
    avg?: { sampleInterval?: number };
  }>;
  d1AnalyticsAdaptiveGroups?: Array<{
    dimensions?: { databaseId?: string; datetimeMinute?: string };
    sum?: { readQueries?: number; writeQueries?: number; rowsRead?: number; rowsWritten?: number };
    quantiles?: { queryBatchTimeMsP90?: number };
    avg?: { sampleInterval?: number };
  }>;
  durableObjectsInvocationsAdaptiveGroups?: Array<{
    dimensions?: { namespaceId?: string; datetimeMinute?: string };
    sum?: { requests?: number; errors?: number };
    avg?: { sampleInterval?: number };
  }>;
  durableObjectsPeriodicGroups?: Array<{
    dimensions?: { namespaceId?: string; datetimeMinute?: string };
    quantiles?: {
      memoryUsageBytesP50?: number;
      memoryUsageBytesP95?: number;
      memoryUsageBytesP99?: number;
      memoryUsageBytesP999?: number;
    };
  }>;
  aiInferenceAdaptiveGroups?: Array<{
    dimensions?: { modelId?: string; datetimeMinute?: string };
    count?: number;
    sum?: { requests?: number; errors?: number; neurons?: number; totalNeurons?: number };
    avg?: { sampleInterval?: number };
  }>;
}

interface SlowAccountPayload {
  d1StorageAdaptiveGroups?: Array<{
    dimensions?: { databaseId?: string; date?: string };
    max?: { databaseSizeBytes?: number };
  }>;
  d1QueriesAdaptiveGroups?: Array<{
    dimensions?: { databaseId?: string; query?: string };
    count?: number;
    sum?: { queryDurationMs?: number; rowsRead?: number; rowsWritten?: number };
    avg?: { queryDurationMs?: number; durationMs?: number; queryBatchTimeMs?: number };
    max?: { queryDurationMs?: number; durationMs?: number; queryBatchTimeMs?: number };
  }>;
  r2OperationsAdaptiveGroups?: Array<{
    dimensions?: { bucketName?: string; actionType?: string; datetimeFifteenMinutes?: string };
    sum?: { requests?: number };
  }>;
  r2StorageAdaptiveGroups?: Array<{
    dimensions?: { bucketName?: string; datetimeFifteenMinutes?: string };
    max?: { payloadSize?: number; objectCount?: number };
  }>;
  r2BandwidthUsageAdaptiveGroups?: Array<{
    dimensions?: { bucketName?: string; datetimeFifteenMinutes?: string };
    sum?: { bytesUpload?: number; bytesDownload?: number; uploadBytes?: number; downloadBytes?: number; ingressBytes?: number; egressBytes?: number };
  }>;
  durableObjectsStorageGroups?: Array<{
    dimensions?: { namespaceId?: string; date?: string };
    max?: { storedBytes?: number };
  }>;
}

/**
 * Runs a consolidated multi-dataset GraphQL query first (single payload for
 * rate-limit efficiency). If Cloudflare rejects any dataset (e.g., plan-gated
 * or unavailable schema field), falls back to querying each dataset separately
 * so healthy datasets still ingest cleanly.
 */
async function executeAccountDatasets<T extends object, K extends string>(
  client: CloudflareClient,
  datasets: K[],
  buildQuery: (keys: K[]) => string,
  buildVars: (keys: K[]) => Record<string, unknown>
): Promise<{ data: T; errors: string[]; anySucceeded: boolean }> {
  if (datasets.length === 0) {
    return { data: {} as T, errors: [], anySucceeded: true };
  }

  const combined = await client.graphql<{ viewer?: { accounts?: T[] } }>(
    buildQuery(datasets),
    buildVars(datasets)
  );
  if (combined.ok && combined.data?.viewer?.accounts?.[0]) {
    return { data: combined.data.viewer.accounts[0], errors: [], anySucceeded: true };
  }
  if (datasets.length === 1) {
    return {
      data: combined.data?.viewer?.accounts?.[0] ?? ({} as T),
      errors: combined.errors ?? [],
      anySucceeded: Boolean(combined.data?.viewer?.accounts?.[0]),
    };
  }

  // Fallback: isolate each dataset so one unavailable dataset doesn't abort the others
  const merged: Record<string, unknown> = {};
  const errors: string[] = [];
  let anySucceeded = false;

  for (const key of datasets) {
    const res = await client.graphql<{ viewer?: { accounts?: Array<Record<string, unknown>> } }>(
      buildQuery([key]),
      buildVars([key])
    );
    const acct = res.data?.viewer?.accounts?.[0];
    if (acct) {
      Object.assign(merged, acct);
      anySucceeded = true;
    }
    if (res.errors?.length) {
      errors.push(...res.errors.map((e) => `${key}: ${e}`));
    }
  }

  return { data: merged as T, errors, anySucceeded };
}

export async function runFastPoll(
  db: D1Database,
  env: Env,
  account: CloudflareAccountWithSecret,
  opts: { fetchFn?: typeof fetch; nowSec?: number; lookbackMinutes?: number } = {}
): Promise<PollResult> {
  const startedAt = nowIso();
  const nowSec = opts.nowSec ?? Math.floor(Date.now() / 1000);
  const bucketTs = Math.floor(nowSec / 60) * 60;
  const lookbackSec = (opts.lookbackMinutes ?? 5) * 60;
  const window = clampWindowToLimits(nowSec - lookbackSec, nowSec, DEFAULT_FAST_LIMITS, nowSec);
  const errors: string[] = [];

  let token: string;
  try {
    token = await decryptSecret(account.encrypted_token, account.token_iv, env.TOKEN_ENCRYPTION_KEY);
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'failed to decrypt token';
    return { poller_type: 'fast', status: 'error', points_written: 0, errors: [msg] };
  }

  const client = new CloudflareClient(token, opts.fetchFn);
  const topo = await loadTopologyLookup(db, account.id);
  const fallbackAppId = topo.sharedAppId || account.id;
  const points: NormalizedMetricPoint[] = [];

  const pushPoint = (
    appId: string,
    resourceType: ResourceType,
    resourceId: string,
    metricName: string,
    ts: number,
    value: number,
    tags: Record<string, unknown> | null = null
  ) => {
    if (!Number.isFinite(value)) return;
    points.push({
      organization_id: account.organization_id,
      cf_account_record_id: account.id,
      account_id: account.cf_account_id,
      app_id: appId,
      resource_type: resourceType,
      resource_id: resourceId,
      metric_name: metricName,
      bucket_ts: ts,
      metric_value: value,
      tags_json: tags ? JSON.stringify(tags) : null,
    });
  };

  // 1. Account-level fast GraphQL payload (only datasets relevant to discovered resources)
  const fastDatasets: FastDatasetKey[] = ['workers'];
  if (topo.hasD1) fastDatasets.push('d1');
  if (topo.hasDO) fastDatasets.push('doInvocations', 'doMemory');
  if (topo.hasAI) fastDatasets.push('ai');

  const acctResult = await executeAccountDatasets<FastAccountPayload, FastDatasetKey>(
    client,
    fastDatasets,
    buildFastAccountPollQuery,
    () => ({
      accountTag: account.cf_account_id,
      start: window.startIso,
      end: window.endIso,
    })
  );

  if (acctResult.errors.length) {
    errors.push(...acctResult.errors);
  }

  const acctData = acctResult.data;

  // Workers invocations
  for (const row of acctData.workersInvocationsAdaptive || []) {
    const scriptName = row.dimensions?.scriptName;
    if (!scriptName) continue;
    const appId = topo.appIdByScript.get(scriptName) || fallbackAppId;
    const ts = toBucketTs(row.dimensions?.datetimeMinute, 60, bucketTs);
    const si = row.avg?.sampleInterval;

    const requests = applyAbrScaling(Number(row.sum?.requests ?? 0), si);
    const errCount = applyAbrScaling(Number(row.sum?.errors ?? 0), si);
    const subrequests = applyAbrScaling(Number(row.sum?.subrequests ?? 0), si);

    pushPoint(appId, 'worker', scriptName, 'requests', ts, requests);
    pushPoint(appId, 'worker', scriptName, 'errors', ts, errCount);
    pushPoint(appId, 'worker', scriptName, 'subrequests', ts, subrequests);

    // Cloudflare workersInvocationsAdaptive returns CPU and wall time quantiles in microseconds (µs);
    // normalize to milliseconds (ms) for dashboards and alert thresholds.
    if (row.quantiles?.cpuTimeP50 !== undefined) {
      pushPoint(appId, 'worker', scriptName, 'cpu_time_p50', ts, Number(row.quantiles.cpuTimeP50) / 1000);
    }
    if (row.quantiles?.cpuTimeP99 !== undefined) {
      pushPoint(appId, 'worker', scriptName, 'cpu_time_p99', ts, Number(row.quantiles.cpuTimeP99) / 1000);
    }
    const wallP50 = row.quantiles?.wallTimeP50 ?? row.quantiles?.durationP50;
    const wallP99 = row.quantiles?.wallTimeP99 ?? row.quantiles?.durationP99;
    if (wallP50 !== undefined) {
      pushPoint(appId, 'worker', scriptName, 'wall_time_p50', ts, Number(wallP50) / 1000);
    }
    if (wallP99 !== undefined) {
      pushPoint(appId, 'worker', scriptName, 'wall_time_p99', ts, Number(wallP99) / 1000);
    }
  }

  // D1 analytics
  for (const row of acctData.d1AnalyticsAdaptiveGroups || []) {
    const dbId = row.dimensions?.databaseId;
    if (!dbId) continue;
    const appId = topo.appIdByResource.get(`d1::${dbId}`) || fallbackAppId;
    const ts = toBucketTs(row.dimensions?.datetimeMinute, 60, bucketTs);
    const si = row.avg?.sampleInterval;

    pushPoint(appId, 'd1', dbId, 'read_queries', ts, applyAbrScaling(Number(row.sum?.readQueries ?? 0), si));
    pushPoint(appId, 'd1', dbId, 'write_queries', ts, applyAbrScaling(Number(row.sum?.writeQueries ?? 0), si));
    pushPoint(appId, 'd1', dbId, 'rows_read', ts, applyAbrScaling(Number(row.sum?.rowsRead ?? 0), si));
    pushPoint(appId, 'd1', dbId, 'rows_written', ts, applyAbrScaling(Number(row.sum?.rowsWritten ?? 0), si));
    if (row.quantiles?.queryBatchTimeMsP90 !== undefined) {
      pushPoint(appId, 'd1', dbId, 'query_batch_p90_ms', ts, Number(row.quantiles.queryBatchTimeMsP90));
    }
  }

  // Durable Objects invocations
  for (const row of acctData.durableObjectsInvocationsAdaptiveGroups || []) {
    const nsId = row.dimensions?.namespaceId;
    if (!nsId) continue;
    const appId = topo.appIdByResource.get(`durable_object::${nsId}`) || fallbackAppId;
    const ts = toBucketTs(row.dimensions?.datetimeMinute, 60, bucketTs);
    const si = row.avg?.sampleInterval;

    pushPoint(appId, 'durable_object', nsId, 'requests', ts, applyAbrScaling(Number(row.sum?.requests ?? 0), si));
    pushPoint(appId, 'durable_object', nsId, 'errors', ts, applyAbrScaling(Number(row.sum?.errors ?? 0), si));
  }

  // Durable Objects isolate memory quantiles (from durableObjectsPeriodicGroups)
  for (const row of acctData.durableObjectsPeriodicGroups || []) {
    const nsId = row.dimensions?.namespaceId;
    if (!nsId) continue;
    const appId = topo.appIdByResource.get(`durable_object::${nsId}`) || fallbackAppId;
    const ts = toBucketTs(row.dimensions?.datetimeMinute, 60, bucketTs);

    if (row.quantiles?.memoryUsageBytesP50 !== undefined) {
      pushPoint(appId, 'durable_object', nsId, 'memory_p50_bytes', ts, Number(row.quantiles.memoryUsageBytesP50));
    }
    if (row.quantiles?.memoryUsageBytesP95 !== undefined) {
      pushPoint(appId, 'durable_object', nsId, 'memory_p95_bytes', ts, Number(row.quantiles.memoryUsageBytesP95));
    }
    if (row.quantiles?.memoryUsageBytesP99 !== undefined) {
      pushPoint(appId, 'durable_object', nsId, 'memory_p99_bytes', ts, Number(row.quantiles.memoryUsageBytesP99));
    }
    if (row.quantiles?.memoryUsageBytesP999 !== undefined) {
      pushPoint(appId, 'durable_object', nsId, 'memory_p999_bytes', ts, Number(row.quantiles.memoryUsageBytesP999));
    }
  }

  // Workers AI inference
  const aiTargetApp =
    topo.aiAppIds.length === 1
      ? topo.aiAppIds[0]
      : topo.nonSharedAppIds.length === 1
        ? topo.nonSharedAppIds[0]
        : fallbackAppId;
  for (const row of acctData.aiInferenceAdaptiveGroups || []) {
    const modelId = row.dimensions?.modelId || 'unknown-model';
    const ts = toBucketTs(row.dimensions?.datetimeMinute, 60, bucketTs);
    const si = row.avg?.sampleInterval;
    const resId = `ai:${modelId}`;

    const reqCount = row.count ?? row.sum?.requests ?? 0;
    const errCount = row.sum?.errors ?? 0;
    const neurons = row.sum?.totalNeurons ?? row.sum?.neurons ?? 0;

    pushPoint(aiTargetApp, 'ai', resId, 'ai_requests', ts, applyAbrScaling(Number(reqCount), si), { model: modelId });
    pushPoint(aiTargetApp, 'ai', resId, 'ai_errors', ts, applyAbrScaling(Number(errCount), si), { model: modelId });
    pushPoint(aiTargetApp, 'ai', resId, 'neurons', ts, applyAbrScaling(Number(neurons), si), { model: modelId });
  }

  // 2. Zone-level HTTP edge metrics — chunked at <= 10 zones per GraphQL request
  for (let i = 0; i < topo.zoneIds.length; i += MAX_ZONES_PER_GRAPHQL_QUERY) {
    const chunk = topo.zoneIds.slice(i, i + MAX_ZONES_PER_GRAPHQL_QUERY);
    const zoneRes = await client.graphql<{
      viewer?: {
        zones?: Array<{
          zoneTag?: string;
          httpRequestsAdaptiveGroups?: Array<{
            dimensions?: {
              datetimeMinute?: string;
              edgeResponseStatus?: number;
              cacheStatus?: string;
            };
            count?: number;
            avg?: { sampleInterval?: number };
          }>;
        }>;
      };
    }>(FAST_ZONES_POLL_QUERY, {
      zoneTags: chunk,
      start: window.startIso,
      end: window.endIso,
    });

    if (zoneRes.errors?.length) {
      errors.push(...zoneRes.errors);
    }

    for (const zone of zoneRes.data?.viewer?.zones || []) {
      const zoneId = zone.zoneTag;
      if (!zoneId) continue;
      const appId = topo.appIdByResource.get(`zone::${zoneId}`) || fallbackAppId;

      const byMinute = new Map<
        number,
        {
          total: number;
          s2xx: number;
          s3xx: number;
          s4xx: number;
          s404: number;
          s5xx: number;
          cacheHits: number;
        }
      >();

      for (const row of zone.httpRequestsAdaptiveGroups || []) {
        const ts = toBucketTs(row.dimensions?.datetimeMinute, 60, bucketTs);
        const scaled = applyAbrScaling(Number(row.count ?? 0), row.avg?.sampleInterval);
        const status = Number(row.dimensions?.edgeResponseStatus ?? 0);
        const cache = String(row.dimensions?.cacheStatus || '').toLowerCase();

        let agg = byMinute.get(ts);
        if (!agg) {
          agg = { total: 0, s2xx: 0, s3xx: 0, s4xx: 0, s404: 0, s5xx: 0, cacheHits: 0 };
          byMinute.set(ts, agg);
        }
        agg.total += scaled;
        if (status >= 200 && status < 300) agg.s2xx += scaled;
        else if (status >= 300 && status < 400) agg.s3xx += scaled;
        else if (status >= 400 && status < 500) {
          agg.s4xx += scaled;
          if (status === 404) agg.s404 += scaled;
        } else if (status >= 500) agg.s5xx += scaled;

        if (cache === 'hit' || cache === 'stale' || cache === 'revalidated') {
          agg.cacheHits += scaled;
        }
      }

      for (const [ts, agg] of byMinute) {
        pushPoint(appId, 'zone', zoneId, 'http_requests', ts, agg.total);
        pushPoint(appId, 'zone', zoneId, 'http_2xx', ts, agg.s2xx);
        pushPoint(appId, 'zone', zoneId, 'http_3xx', ts, agg.s3xx);
        pushPoint(appId, 'zone', zoneId, 'http_4xx', ts, agg.s4xx);
        pushPoint(appId, 'zone', zoneId, 'http_404', ts, agg.s404);
        pushPoint(appId, 'zone', zoneId, 'http_5xx', ts, agg.s5xx);
        pushPoint(appId, 'zone', zoneId, 'cache_hits', ts, agg.cacheHits);
      }
    }
  }

  const written = await upsertMetricPoints(db, points);

  // Best-effort sync of deduplicated hourly Worker error/exception groups via Workers Observability API.
  // Never marks the slow poll as failed when the account token doesn't grant Observability permission.
  try {
    await syncAccountErrorGroups(db, env, account, {
      fetchFn: opts.fetchFn,
      nowSec,
      lookbackMinutes: opts.lookbackMinutes ?? 60,
    });
  } catch {
    // Non-fatal: metrics polling succeeds independently of Workers Logs availability
  }

  const finishedAt = nowIso();
  const status: 'ok' | 'partial' | 'error' =
    errors.length === 0 ? 'ok' : acctResult.anySucceeded ? 'partial' : 'error';

  await db.batch([
    db
      .prepare(
        `UPDATE cloudflare_accounts
         SET last_fast_poll_at = ?, last_error = ?, token_status = ?, updated_at = ?
         WHERE id = ?`
      )
      .bind(
        finishedAt,
        errors.length > 0 ? errors.join('; ') : null,
        status === 'error' ? 'error' : 'valid',
        finishedAt,
        account.id
      ),
    db
      .prepare(
        `INSERT INTO poll_runs (id, organization_id, cf_account_record_id, poller_type, bucket_ts, status, points_written, error_message, started_at, finished_at)
         VALUES (?, ?, ?, 'fast', ?, ?, ?, ?, ?, ?)`
      )
      .bind(
        crypto.randomUUID(),
        account.organization_id,
        account.id,
        bucketTs,
        status,
        written,
        errors.length > 0 ? errors.join('; ') : null,
        startedAt,
        finishedAt
      ),
  ]);

  return { poller_type: 'fast', status, points_written: written, errors };
}

export async function runSlowPoll(
  db: D1Database,
  env: Env,
  account: CloudflareAccountWithSecret,
  opts: { fetchFn?: typeof fetch; nowSec?: number; lookbackMinutes?: number } = {}
): Promise<PollResult> {
  const startedAt = nowIso();
  const nowSec = opts.nowSec ?? Math.floor(Date.now() / 1000);
  const bucketTs = Math.floor(nowSec / 900) * 900;
  const lookbackSec = (opts.lookbackMinutes ?? 60) * 60;
  const window = clampWindowToLimits(nowSec - lookbackSec, nowSec, DEFAULT_SLOW_LIMITS, nowSec);
  const endDate = new Date(window.endSec * 1000).toISOString().slice(0, 10);
  const startDate = new Date((window.endSec - 24 * 3600) * 1000).toISOString().slice(0, 10);
  const errors: string[] = [];

  let token: string;
  try {
    token = await decryptSecret(account.encrypted_token, account.token_iv, env.TOKEN_ENCRYPTION_KEY);
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'failed to decrypt token';
    return { poller_type: 'slow', status: 'error', points_written: 0, errors: [msg] };
  }

  const client = new CloudflareClient(token, opts.fetchFn);
  const topo = await loadTopologyLookup(db, account.id);
  const fallbackAppId = topo.sharedAppId || account.id;
  const points: NormalizedMetricPoint[] = [];

  const pushPoint = (
    appId: string,
    resourceType: ResourceType,
    resourceId: string,
    metricName: string,
    ts: number,
    value: number
  ) => {
    if (!Number.isFinite(value)) return;
    points.push({
      organization_id: account.organization_id,
      cf_account_record_id: account.id,
      account_id: account.cf_account_id,
      app_id: appId,
      resource_type: resourceType,
      resource_id: resourceId,
      metric_name: metricName,
      bucket_ts: ts,
      metric_value: value,
      tags_json: null,
    });
  };

  const slowDatasets: SlowDatasetKey[] = [];
  if (topo.hasD1) slowDatasets.push('d1Storage', 'd1Queries');
  if (topo.hasR2) slowDatasets.push('r2Ops', 'r2Storage', 'r2Bandwidth');
  if (topo.hasDO) slowDatasets.push('doStorage');

  const slowResult = await executeAccountDatasets<SlowAccountPayload, SlowDatasetKey>(
    client,
    slowDatasets,
    buildSlowAccountPollQuery,
    (keys) => {
      const vars: Record<string, unknown> = { accountTag: account.cf_account_id };
      if (keys.some((k) => k !== 'd1Storage' && k !== 'doStorage')) {
        vars.start = window.startIso;
        vars.end = window.endIso;
      }
      if (keys.some((k) => k === 'd1Storage' || k === 'doStorage')) {
        vars.startDate = startDate;
        vars.endDate = endDate;
      }
      return vars;
    }
  );

  if (slowResult.errors.length) {
    errors.push(...slowResult.errors);
  }

  let slowQueriesWritten = 0;
  const acctData = slowResult.data;

  // D1 storage footprint
  for (const row of acctData.d1StorageAdaptiveGroups || []) {
    const dbId = row.dimensions?.databaseId;
    if (!dbId || row.max?.databaseSizeBytes === undefined) continue;
    const appId = topo.appIdByResource.get(`d1::${dbId}`) || fallbackAppId;
    pushPoint(appId, 'd1', dbId, 'database_size_bytes', bucketTs, Number(row.max.databaseSizeBytes));
  }

  // D1 top slow queries (keyed to hourly bucket matching datetimeHour filter to avoid 4x over-counting)
  const slowQueryBucketTs = Math.floor(nowSec / 3600) * 3600;
  const slowQueryStmts: D1PreparedStatement[] = [];
  for (const row of acctData.d1QueriesAdaptiveGroups || []) {
    const dbId = row.dimensions?.databaseId;
    const queryText = row.dimensions?.query;
    if (!dbId || !queryText) continue;
    const appId = topo.appIdByResource.get(`d1::${dbId}`) || fallbackAppId;
    const queryHash = await hashQuery(queryText);
    const avgMs = row.avg?.queryDurationMs ?? row.avg?.queryBatchTimeMs ?? row.avg?.durationMs ?? 0;
    const maxMs = row.max?.queryDurationMs ?? row.max?.queryBatchTimeMs ?? row.max?.durationMs ?? avgMs;
    slowQueryStmts.push(
      db
        .prepare(
          `INSERT INTO d1_slow_queries (
             id, organization_id, cf_account_record_id, app_id, database_id,
             query_hash, query_text, execution_count, rows_read, rows_written,
             avg_duration_ms, max_duration_ms, bucket_ts, updated_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT(cf_account_record_id, database_id, query_hash, bucket_ts)
           DO UPDATE SET
             app_id = excluded.app_id,
             execution_count = excluded.execution_count,
             rows_read = excluded.rows_read,
             rows_written = excluded.rows_written,
             avg_duration_ms = excluded.avg_duration_ms,
             max_duration_ms = excluded.max_duration_ms,
             updated_at = excluded.updated_at`
        )
        .bind(
          crypto.randomUUID(),
          account.organization_id,
          account.id,
          appId,
          dbId,
          queryHash,
          queryText.slice(0, 2000),
          Number(row.count ?? 0),
          Number(row.sum?.rowsRead ?? 0),
          Number(row.sum?.rowsWritten ?? 0),
          Number(avgMs),
          Number(maxMs),
          slowQueryBucketTs,
          nowIso()
        )
    );
  }
  for (let i = 0; i < slowQueryStmts.length; i += 50) {
    await db.batch(slowQueryStmts.slice(i, i + 50));
  }
  slowQueriesWritten = slowQueryStmts.length;

  // R2 operations (Class A vs Class B)
  const r2Ops = new Map<string, { appId: string; bucket: string; ts: number; classA: number; classB: number }>();
  for (const row of acctData.r2OperationsAdaptiveGroups || []) {
    const bucket = row.dimensions?.bucketName;
    if (!bucket) continue;
    const ts = toBucketTs(row.dimensions?.datetimeFifteenMinutes, 900, bucketTs);
    const appId = topo.appIdByResource.get(`r2::${bucket}`) || fallbackAppId;
    const key = `${bucket}|${ts}`;
    let agg = r2Ops.get(key);
    if (!agg) {
      agg = { appId, bucket, ts, classA: 0, classB: 0 };
      r2Ops.set(key, agg);
    }
    const cls = classifyR2Action(row.dimensions?.actionType || '');
    const count = Number(row.sum?.requests ?? 0);
    if (cls === 'class_a') agg.classA += count;
    else if (cls === 'class_b') agg.classB += count;
  }
  for (const agg of r2Ops.values()) {
    pushPoint(agg.appId, 'r2', agg.bucket, 'r2_class_a_ops', agg.ts, agg.classA);
    pushPoint(agg.appId, 'r2', agg.bucket, 'r2_class_b_ops', agg.ts, agg.classB);
  }

  // R2 storage footprint
  for (const row of acctData.r2StorageAdaptiveGroups || []) {
    const bucket = row.dimensions?.bucketName;
    if (!bucket) continue;
    const ts = toBucketTs(row.dimensions?.datetimeFifteenMinutes, 900, bucketTs);
    const appId = topo.appIdByResource.get(`r2::${bucket}`) || fallbackAppId;
    if (row.max?.payloadSize !== undefined) {
      pushPoint(appId, 'r2', bucket, 'r2_payload_bytes', ts, Number(row.max.payloadSize));
    }
    if (row.max?.objectCount !== undefined) {
      pushPoint(appId, 'r2', bucket, 'r2_object_count', ts, Number(row.max.objectCount));
    }
  }

  // R2 bandwidth (>= 100 KiB)
  for (const row of acctData.r2BandwidthUsageAdaptiveGroups || []) {
    const bucket = row.dimensions?.bucketName;
    if (!bucket) continue;
    const ts = toBucketTs(row.dimensions?.datetimeFifteenMinutes, 900, bucketTs);
    const appId = topo.appIdByResource.get(`r2::${bucket}`) || fallbackAppId;
    const ingress = row.sum?.bytesUpload ?? row.sum?.uploadBytes ?? row.sum?.ingressBytes;
    const egress = row.sum?.bytesDownload ?? row.sum?.downloadBytes ?? row.sum?.egressBytes;
    if (ingress !== undefined) {
      pushPoint(appId, 'r2', bucket, 'r2_ingress_bytes', ts, Number(ingress));
    }
    if (egress !== undefined) {
      pushPoint(appId, 'r2', bucket, 'r2_egress_bytes', ts, Number(egress));
    }
  }

  // Durable Objects persistent storage (account-level rollup when namespaceId isn't present)
  const defaultDoAppId = topo.doAppIds.length === 1 ? topo.doAppIds[0] : fallbackAppId;
  for (const row of acctData.durableObjectsStorageGroups || []) {
    if (row.max?.storedBytes === undefined) continue;
    const nsId = row.dimensions?.namespaceId || 'do:account';
    const appId = row.dimensions?.namespaceId
      ? topo.appIdByResource.get(`durable_object::${nsId}`) || defaultDoAppId
      : defaultDoAppId;
    pushPoint(appId, 'durable_object', nsId, 'do_stored_bytes', bucketTs, Number(row.max.storedBytes));
  }

  const written = await upsertMetricPoints(db, points);

  // Best-effort sync of deduplicated hourly Worker error/exception groups via Workers Observability API.
  // Never marks the slow poll as failed when the account token doesn't grant Observability permission.
  try {
    await syncAccountErrorGroups(db, env, account, {
      fetchFn: opts.fetchFn,
      nowSec,
      lookbackMinutes: opts.lookbackMinutes ?? 60,
    });
  } catch {
    // Non-fatal: metrics polling succeeds independently of Workers Logs availability
  }

  const finishedAt = nowIso();
  const status: 'ok' | 'partial' | 'error' =
    errors.length === 0 ? 'ok' : slowResult.anySucceeded ? 'partial' : 'error';

  await db.batch([
    db
      .prepare(
        `UPDATE cloudflare_accounts
         SET last_slow_poll_at = ?, last_error = ?, updated_at = ?
         WHERE id = ?`
      )
      .bind(finishedAt, errors.length > 0 ? errors.join('; ') : null, finishedAt, account.id),
    db
      .prepare(
        `INSERT INTO poll_runs (id, organization_id, cf_account_record_id, poller_type, bucket_ts, status, points_written, error_message, started_at, finished_at)
         VALUES (?, ?, ?, 'slow', ?, ?, ?, ?, ?, ?)`
      )
      .bind(
        crypto.randomUUID(),
        account.organization_id,
        account.id,
        bucketTs,
        status,
        written,
        errors.length > 0 ? errors.join('; ') : null,
        startedAt,
        finishedAt
      ),
  ]);

  return {
    poller_type: 'slow',
    status,
    points_written: written,
    slow_queries_written: slowQueriesWritten,
    errors,
  };
}

export const TELEMETRY_RETENTION_DAYS = 30;
export const ERROR_GROUPS_RETENTION_DAYS = 14;
export const ALERT_HISTORY_RETENTION_DAYS = 90;

/**
 * Prunes expired telemetry points, slow queries, poll runs (>30d),
 * grouped worker errors (>14d), and resolved alert history (>90d) to keep D1 storage bounded.
 */
export async function pruneOldTelemetry(
  db: D1Database,
  nowSec = Math.floor(Date.now() / 1000)
): Promise<void> {
  const telemetryCutoff = nowSec - TELEMETRY_RETENTION_DAYS * 86400;
  const errorGroupsCutoff = nowSec - ERROR_GROUPS_RETENTION_DAYS * 86400;
  const alertCutoffIso = new Date((nowSec - ALERT_HISTORY_RETENTION_DAYS * 86400) * 1000).toISOString();
  await db.batch([
    db.prepare(`DELETE FROM metric_points WHERE bucket_ts < ?`).bind(telemetryCutoff),
    db.prepare(`DELETE FROM d1_slow_queries WHERE bucket_ts < ?`).bind(telemetryCutoff),
    db.prepare(`DELETE FROM poll_runs WHERE bucket_ts < ?`).bind(telemetryCutoff),
    db.prepare(`DELETE FROM worker_error_groups WHERE bucket_ts < ?`).bind(errorGroupsCutoff),
    db
      .prepare(`DELETE FROM alert_events WHERE status = 'resolved' AND resolved_at IS NOT NULL AND resolved_at < ?`)
      .bind(alertCutoffIso),
  ]);
}

// Cron Trigger dispatcher:
// - every 1 minute: Fast Poller across all enabled accounts + Alert evaluation
// - every 15 minutes: Auto-Discovery + Slow Poller + Alert evaluation + Retention pruning
export async function runScheduledTasks(
  cron: string,
  env: Env,
  evaluateAlertsFn: (db: D1Database, env: Env, organizationId: string, cfAccountRecordId: string) => Promise<unknown>,
  fetchFn?: typeof fetch
): Promise<void> {
  const { results } = await env.DB.prepare(
    `SELECT * FROM cloudflare_accounts WHERE is_enabled = 1 AND token_status <> 'invalid'`
  ).all<Record<string, unknown>>();

  const accounts = results.map(mapCloudflareAccountWithSecret);
  const isSlowCron = cron.includes('15');

  for (const account of accounts) {
    try {
      if (isSlowCron) {
        await runAccountDiscovery(env.DB, env, account, fetchFn);
        await runSlowPoll(env.DB, env, account, { fetchFn });
      } else {
        await runFastPoll(env.DB, env, account, { fetchFn });
      }
      await evaluateAlertsFn(env.DB, env, account.organization_id, account.id);
    } catch (err) {
      console.error(
        JSON.stringify({
          type: 'cron_poll_error',
          cron,
          account_id: account.id,
          message: err instanceof Error ? err.message : String(err),
        })
      );
    }
  }

  if (isSlowCron) {
    try {
      await pruneOldTelemetry(env.DB);
    } catch (err) {
      console.error(
        JSON.stringify({
          type: 'telemetry_prune_error',
          message: err instanceof Error ? err.message : String(err),
        })
      );
    }
  }
}
