import { applyD1Migrations, env, SELF } from 'cloudflare:test';
import { afterEach, beforeAll, describe, expect, it } from 'vitest';
import { hashPassword } from '../src/auth/password';
import { CloudflareClient, setCloudflareFetch } from '../src/cloudflare/client';
import { applyAbrScaling, clampWindowToLimits } from '../src/cloudflare/graphql';
import { encryptSecret } from '../src/crypto/tokenCrypto';
import { mapCloudflareAccountWithSecret } from '../src/db/mappers';
import { generateDashboardAiSummary, parseAiSummaryResponse } from '../src/services/aiSummary';
import { dispatchWebhook, evaluateAccountAlerts } from '../src/services/alerts';
import { buildApplicationDashboard } from '../src/services/dashboards';
import {
  matchResourceByHeuristic,
  runAccountDiscovery,
  SHARED_BUCKET_SCRIPT,
} from '../src/services/discovery';
import {
  computeErrorFingerprint,
  fetchApplicationLiveLogs,
  normalizeErrorTemplate,
  syncAccountErrorGroups,
} from '../src/services/logs';
import { pruneOldTelemetry, runFastPoll, runSlowPoll, upsertMetricPoints } from '../src/services/poller';

const BASE = 'http://localhost';
const CF_ACCOUNT_ID = 'a1b2c3d4e5f60718293a4b5c6d7e8f90';

async function setupOrgAndAccount() {
  const orgId = crypto.randomUUID();
  const userId = crypto.randomUUID();
  const now = new Date().toISOString();
  await env.DB.batch([
    env.DB.prepare(
      `INSERT INTO organizations (id, name, description, created_at, updated_at) VALUES (?, 'Pipeline Org', '', ?, ?)`
    ).bind(orgId, now, now),
    env.DB.prepare(
      `INSERT INTO users (id, email, password_hash, role, first_name, last_name, is_active, must_change_password, organization_id, created_at, updated_at)
       VALUES (?, ?, ?, 'org_admin', 'Pipe', 'Admin', 1, 0, ?, ?, ?)`
    ).bind(userId, `pipe-${orgId}@example.com`, await hashPassword('Pipe!Pass123'), orgId, now, now),
  ]);

  const enc = await encryptSecret('cf-test-read-token', env.TOKEN_ENCRYPTION_KEY);
  const acctRecordId = crypto.randomUUID();
  await env.DB.prepare(
    `INSERT INTO cloudflare_accounts (
       id, organization_id, name, cf_account_id, encrypted_token, token_iv,
       token_status, permissions_json, is_enabled, created_at, updated_at
     ) VALUES (?, ?, 'Prod CF', ?, ?, ?, 'valid', '{"account_analytics":true}', 1, ?, ?)`
  )
    .bind(acctRecordId, orgId, CF_ACCOUNT_ID, enc.ciphertext, enc.iv, now, now)
    .run();

  const row = await env.DB.prepare(`SELECT * FROM cloudflare_accounts WHERE id = ?`)
    .bind(acctRecordId)
    .first<Record<string, unknown>>();

  return {
    orgId,
    userId,
    account: mapCloudflareAccountWithSecret(row!),
  };
}

function mockJson(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

describe('Datapup Discovery, Telemetry Pipeline, Dashboards & Alert Engine', () => {
  beforeAll(async () => {
    await applyD1Migrations(env.DB, env.TEST_MIGRATIONS);
  });

  afterEach(() => {
    setCloudflareFetch(null);
  });

  it('never binds CloudflareClient as `this` when invoking fetch', async () => {
    let seenThis: unknown = 'unset';
    const strictFetch = function (this: unknown) {
      seenThis = this;
      return Promise.resolve(mockJson({ success: true, result: { id: 'tok', status: 'active' } }));
    } as unknown as typeof fetch;

    const client = new CloudflareClient('tok', strictFetch);
    const res = await client.verifyToken();
    expect(res.valid).toBe(true);
    expect(seenThis).toBeUndefined();
  });

  it('applies ABR sampling scaling and clamps GraphQL query windows', () => {
    expect(applyAbrScaling(50, 10)).toBe(500);
    expect(applyAbrScaling(50, 1)).toBe(50);
    expect(applyAbrScaling(50, undefined)).toBe(50);

    const nowSec = 1_700_000_000;
    const clamped = clampWindowToLimits(
      nowSec - 10 * 3600,
      nowSec + 500,
      { notOlderThanSec: 24 * 3600, maxDurationSec: 3600 },
      nowSec
    );
    expect(clamped.endSec).toBe(nowSec);
    expect(clamped.endSec - clamped.startSec).toBe(3600);
  });

  it('matches resources via naming heuristic fallback accurately', () => {
    const scripts = ['api-gateway', 'billing', 'web'];
    expect(matchResourceByHeuristic('api-gateway-db', scripts)).toBe('api-gateway');
    expect(matchResourceByHeuristic('billing_uploads', scripts)).toBe('billing');
    expect(matchResourceByHeuristic('unrelated-orphan-bucket', scripts)).toBeNull();
  });

  it('runs onboarding verification via HTTP route and never exposes encrypted tokens', async () => {
    setCloudflareFetch(async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url.endsWith('/user/tokens/verify')) {
        return mockJson({ success: true, result: { id: 'tok1', status: 'active' } });
      }
      if (url.endsWith('/graphql')) {
        return mockJson({ data: { viewer: { accounts: [{ accountTag: CF_ACCOUNT_ID }] } } });
      }
      return mockJson({ success: false }, 404);
    });

    // Seed org + login
    const orgId = crypto.randomUUID();
    const email = `onboard-${Date.now()}@example.com`;
    const now = new Date().toISOString();
    await env.DB.batch([
      env.DB.prepare(`INSERT INTO organizations (id, name, description, created_at, updated_at) VALUES (?, 'Onboard Org', '', ?, ?)`).bind(orgId, now, now),
      env.DB.prepare(
        `INSERT INTO users (id, email, password_hash, role, first_name, last_name, is_active, must_change_password, organization_id, created_at, updated_at)
         VALUES (?, ?, ?, 'org_admin', 'On', 'Board', 1, 0, ?, ?, ?)`
      ).bind(crypto.randomUUID(), email, await hashPassword('Onboard!Pass1'), orgId, now, now),
    ]);

    const loginRes = await SELF.fetch(`${BASE}/api/v1/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email, password: 'Onboard!Pass1' }),
    });
    const { access_token } = (await loginRes.json()) as { access_token: string };

    const linkRes = await SELF.fetch(`${BASE}/api/v1/accounts`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${access_token}`,
      },
      body: JSON.stringify({
        name: 'Staging CF',
        cf_account_id: CF_ACCOUNT_ID,
        api_token: 'cf-live-readonly-token',
        skip_initial_discovery: true,
      }),
    });
    expect(linkRes.status).toBe(201);
    const body = (await linkRes.json()) as { account: Record<string, unknown> };
    expect(body.account.cf_account_id).toBe(CF_ACCOUNT_ID);
    expect(body.account.token_status).toBe('valid');
    expect(body.account.encrypted_token).toBeUndefined();
    expect(body.account.token_iv).toBeUndefined();
    expect(body.account.api_token).toBeUndefined();
  });

  it('auto-discovers topology (direct binding, heuristic, shared bucket) and archives disappeared resources', async () => {
    const { orgId, account } = await setupOrgAndAccount();

    let phase = 1;
    const mockFetch: typeof fetch = async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url.endsWith(`/accounts/${CF_ACCOUNT_ID}/workers/scripts`)) {
        const scripts =
          phase === 1
            ? [
                {
                  id: 'api-gateway',
                  created_on: '2026-01-01T00:00:00Z',
                  bindings: [
                    { name: 'DB', type: 'd1', id: 'd1-direct-uuid' },
                    { name: 'AI', type: 'ai' },
                  ],
                },
                { id: 'worker-temp', created_on: '2026-01-02T00:00:00Z', bindings: [] },
              ]
            : [
                {
                  id: 'api-gateway',
                  created_on: '2026-01-01T00:00:00Z',
                  bindings: [{ name: 'DB', type: 'd1', id: 'd1-direct-uuid' }],
                },
              ];
        return mockJson({ success: true, result: scripts });
      }
      if (url.endsWith(`/accounts/${CF_ACCOUNT_ID}/d1/database`)) {
        return mockJson({
          success: true,
          result: [
            { uuid: 'd1-direct-uuid', name: 'prod-primary-db', file_size: 1024000 },
            { uuid: 'd1-heur-uuid', name: 'api-gateway-analytics', file_size: 512000 },
            { uuid: 'd1-shared-uuid', name: 'central-audit-log', file_size: 256000 },
          ],
        });
      }
      if (url.endsWith(`/accounts/${CF_ACCOUNT_ID}/r2/buckets`)) {
        return mockJson({
          success: true,
          result: { buckets: [{ name: 'api-gateway-assets' }, { name: 'shared-backups' }] },
        });
      }
      if (url.endsWith(`/accounts/${CF_ACCOUNT_ID}/workers/durable_objects/namespaces`)) {
        return mockJson({
          success: true,
          result: [{ id: 'do-ns-1', name: 'rate-limiter', script: 'api-gateway', class: 'RateLimiter' }],
        });
      }
      if (url.includes('/zones?account.id=')) {
        return mockJson({
          success: true,
          result: [
            { id: 'zone-1', name: 'example.com', account: { id: CF_ACCOUNT_ID } },
            { id: 'zone-hpa', name: 'highpeaksaudio.com', account: { id: CF_ACCOUNT_ID } },
          ],
        });
      }
      if (url.endsWith('/zones/zone-1/workers/routes')) {
        return mockJson({
          success: true,
          result: [{ id: 'r1', pattern: 'api.example.com/*', script: 'api-gateway' }],
        });
      }
      if (url.endsWith('/zones/zone-hpa/workers/routes')) {
        return mockJson({ success: true, result: [] });
      }
      if (url.endsWith(`/accounts/${CF_ACCOUNT_ID}/pages/projects`)) {
        return mockJson({ success: true, result: [] });
      }
      if (url.endsWith(`/accounts/${CF_ACCOUNT_ID}/workers/domains`)) {
        return mockJson({ success: true, result: [] });
      }
      return mockJson({ success: false, errors: [{ message: `unmocked ${url}` }] }, 404);
    };

    // Phase 1 discovery: unused zone-hpa (no Worker/Pages attached) is ignored
    const summary1 = await runAccountDiscovery(env.DB, env, account, mockFetch);
    expect(summary1.applications_active).toBe(3); // api-gateway, worker-temp, __shared__
    expect(summary1.warnings).toHaveLength(0);

    const apps1 = await env.DB.prepare(
      `SELECT id, name, script_name, is_shared_bucket, status FROM applications WHERE cf_account_record_id = ?`
    )
      .bind(account.id)
      .all<{ id: string; name: string; script_name: string; is_shared_bucket: number; status: string }>();

    const apiGatewayApp = apps1.results.find((a) => a.script_name === 'api-gateway')!;
    const sharedApp = apps1.results.find((a) => a.script_name === SHARED_BUCKET_SCRIPT)!;
    expect(apiGatewayApp).toBeDefined();
    expect(sharedApp).toBeDefined();
    expect(apps1.results.find((a) => a.name === 'highpeaksaudio.com')).toBeUndefined();

    const resources = await env.DB.prepare(
      `SELECT resource_type, resource_id, app_id, match_confidence FROM discovered_resources WHERE cf_account_record_id = ?`
    )
      .bind(account.id)
      .all<{ resource_type: string; resource_id: string; app_id: string; match_confidence: string }>();

    const findRes = (type: string, id: string) =>
      resources.results.find((r) => r.resource_type === type && r.resource_id === id)!;

    // Direct binding -> high confidence on api-gateway
    expect(findRes('d1', 'd1-direct-uuid')).toMatchObject({
      app_id: apiGatewayApp.id,
      match_confidence: 'high',
    });
    // Heuristic fallback -> medium confidence on api-gateway
    expect(findRes('d1', 'd1-heur-uuid')).toMatchObject({
      app_id: apiGatewayApp.id,
      match_confidence: 'medium',
    });
    expect(findRes('r2', 'api-gateway-assets')).toMatchObject({
      app_id: apiGatewayApp.id,
      match_confidence: 'medium',
    });
    // Unassigned -> low confidence in Account Shared Infrastructure
    expect(findRes('d1', 'd1-shared-uuid')).toMatchObject({
      app_id: sharedApp.id,
      match_confidence: 'low',
    });
    expect(findRes('r2', 'shared-backups')).toMatchObject({
      app_id: sharedApp.id,
      match_confidence: 'low',
    });
    // DO owning script -> high confidence
    expect(findRes('durable_object', 'do-ns-1')).toMatchObject({
      app_id: apiGatewayApp.id,
      match_confidence: 'high',
    });
    // Default 7 alert rules seeded
    const rules = await env.DB.prepare(
      `SELECT rule_key FROM alert_rules WHERE organization_id = ? AND cf_account_record_id = ?`
    )
      .bind(orgId, account.id)
      .all<{ rule_key: string }>();
    expect(rules.results.length).toBe(7);

    // Phase 2: worker-temp disappears -> transitions to archived (never hard-deleted)
    phase = 2;
    const summary2 = await runAccountDiscovery(env.DB, env, account, mockFetch);
    expect(summary2.applications_archived).toBe(1);
    const archivedApp = await env.DB.prepare(
      `SELECT status FROM applications WHERE cf_account_record_id = ? AND script_name = 'worker-temp'`
    )
      .bind(account.id)
      .first<{ status: string }>();
    expect(archivedApp?.status).toBe('archived');
  });

  it('polls Fast & Slow GraphQL telemetry with ABR compensation, idempotency, sparse window resolution, and triggers/resolves alerts with webhooks', async () => {
    const { orgId, account } = await setupOrgAndAccount();
    const nowSec = Math.floor(Date.now() / 1000 / 60) * 60;
    const appId = crypto.randomUUID();
    const nowIsoStr = new Date(nowSec * 1000).toISOString();

    await env.DB.batch([
      env.DB.prepare(
        `INSERT INTO applications (id, organization_id, cf_account_record_id, name, script_name, is_shared_bucket, status, last_seen_at, created_at, updated_at)
         VALUES (?, ?, ?, 'edge-api', 'edge-api', 0, 'active', ?, ?, ?)`
      ).bind(appId, orgId, account.id, nowIsoStr, nowIsoStr, nowIsoStr),
      env.DB.prepare(
        `INSERT INTO discovered_resources (id, organization_id, cf_account_record_id, app_id, resource_type, resource_id, resource_name, match_confidence, status, last_seen_at, created_at, updated_at)
         VALUES (?, ?, ?, ?, 'd1', 'db-1', 'edge-db', 'high', 'active', ?, ?, ?)`
      ).bind(crypto.randomUUID(), orgId, account.id, appId, nowIsoStr, nowIsoStr, nowIsoStr),
      env.DB.prepare(
        `INSERT INTO discovered_resources (id, organization_id, cf_account_record_id, app_id, resource_type, resource_id, resource_name, match_confidence, status, last_seen_at, created_at, updated_at)
         VALUES (?, ?, ?, ?, 'r2', 'edge-bucket', 'edge-bucket', 'high', 'active', ?, ?, ?)`
      ).bind(crypto.randomUUID(), orgId, account.id, appId, nowIsoStr, nowIsoStr, nowIsoStr),
      env.DB.prepare(
        `INSERT INTO discovered_resources (id, organization_id, cf_account_record_id, app_id, resource_type, resource_id, resource_name, match_confidence, status, last_seen_at, created_at, updated_at)
         VALUES (?, ?, ?, ?, 'zone', 'zone-edge', 'edge.example.com', 'high', 'active', ?, ?, ?)`
      ).bind(crypto.randomUUID(), orgId, account.id, appId, nowIsoStr, nowIsoStr, nowIsoStr),
      env.DB.prepare(
        `INSERT INTO discovered_resources (id, organization_id, cf_account_record_id, app_id, resource_type, resource_id, resource_name, match_confidence, status, last_seen_at, created_at, updated_at)
         VALUES (?, ?, ?, ?, 'ai', 'ai:edge-api', 'Workers AI (AI)', 'high', 'active', ?, ?, ?)`
      ).bind(crypto.randomUUID(), orgId, account.id, appId, nowIsoStr, nowIsoStr, nowIsoStr),
    ]);

    const t0Iso = new Date((nowSec - 60) * 1000).toISOString();
    const graphqlFetch: typeof fetch = async (_input, init) => {
      const body = JSON.parse(String(init?.body || '{}')) as { query?: string };
      if (body.query?.includes('DatapupFastPoll')) {
        return mockJson({
          data: {
            viewer: {
              accounts: [
                {
                  workersInvocationsAdaptive: [
                    {
                      dimensions: { scriptName: 'edge-api', datetimeMinute: t0Iso },
                      sum: { requests: 100, errors: 5, subrequests: 20 },
                      // Cloudflare workersInvocationsAdaptive reports CPU & wall time in microseconds (µs)
                      quantiles: { cpuTimeP50: 4200, cpuTimeP99: 18500, durationP50: 25000, durationP99: 80000 },
                      avg: { sampleInterval: 10 }, // ABR 10x -> 1000 reqs, 50 errs, quantiles unchanged
                    },
                  ],
                  d1AnalyticsAdaptiveGroups: [
                    {
                      dimensions: { databaseId: 'db-1', datetimeMinute: t0Iso },
                      sum: { readQueries: 50, writeQueries: 10, rowsRead: 5000, rowsWritten: 20 },
                      quantiles: { queryBatchTimeMsP90: 12.4 },
                      avg: { sampleInterval: 1 },
                    },
                  ],
                  durableObjectsInvocationsAdaptiveGroups: [],
                  aiInferenceAdaptiveGroups: [
                    {
                      dimensions: { modelId: '@cf/meta/llama-3', datetimeMinute: t0Iso },
                      sum: { requests: 15, errors: 1, neurons: 1200 },
                      avg: { sampleInterval: 1 },
                    },
                  ],
                },
              ],
            },
          },
        });
      }
      if (body.query?.includes('DatapupFastZonesPoll')) {
        return mockJson({
          data: {
            viewer: {
              zones: [
                {
                  zoneTag: 'zone-edge',
                  httpRequestsAdaptiveGroups: [
                    { dimensions: { datetimeMinute: t0Iso, edgeResponseStatus: 200, cacheStatus: 'hit' }, count: 90, avg: { sampleInterval: 10 } },
                    { dimensions: { datetimeMinute: t0Iso, edgeResponseStatus: 404, cacheStatus: 'miss' }, count: 10, avg: { sampleInterval: 10 } },
                  ],
                },
              ],
            },
          },
        });
      }
      if (body.query?.includes('DatapupSlowPoll')) {
        return mockJson({
          data: {
            viewer: {
              accounts: [
                {
                  d1StorageAdaptiveGroups: [
                    { dimensions: { databaseId: 'db-1', date: '2026-12-16' }, max: { databaseSizeBytes: 9_200_000_000 } },
                  ],
                  d1QueriesAdaptiveGroups: [
                    {
                      dimensions: { databaseId: 'db-1', query: 'SELECT * FROM events WHERE unindexed = ?' },
                      count: 42,
                      sum: { rowsRead: 84000, rowsWritten: 0 },
                      avg: { durationMs: 35.5 },
                      max: { durationMs: 120.2 },
                    },
                  ],
                  r2OperationsAdaptiveGroups: [
                    { dimensions: { bucketName: 'edge-bucket', actionType: 'PutObject', datetimeFifteenMinutes: t0Iso }, sum: { requests: 25 } },
                    { dimensions: { bucketName: 'edge-bucket', actionType: 'GetObject', datetimeFifteenMinutes: t0Iso }, sum: { requests: 400 } },
                  ],
                  r2StorageAdaptiveGroups: [
                    { dimensions: { bucketName: 'edge-bucket', datetimeFifteenMinutes: t0Iso }, max: { payloadSize: 2_000_000_000, objectCount: 1500 } },
                  ],
                  r2BandwidthUsageAdaptiveGroups: [
                    { dimensions: { bucketName: 'edge-bucket', datetimeFifteenMinutes: t0Iso }, sum: { ingressBytes: 50_000_000, egressBytes: 200_000_000 } },
                  ],
                  durableObjectsStorageGroups: [],
                },
              ],
            },
          },
        });
      }
      return mockJson({ errors: [{ message: 'unexpected query' }] }, 400);
    };

    // Run Fast Poll twice -> idempotent upsert must not double-count
    const fast1 = await runFastPoll(env.DB, env, account, { fetchFn: graphqlFetch, nowSec });
    const fast2 = await runFastPoll(env.DB, env, account, { fetchFn: graphqlFetch, nowSec });
    expect(fast1.status).toBe('ok');
    expect(fast2.status).toBe('ok');

    const slow = await runSlowPoll(env.DB, env, account, { fetchFn: graphqlFetch, nowSec });
    expect(slow.status).toBe('ok');
    expect(slow.slow_queries_written).toBe(1);

    // Build dynamic dashboard and verify ABR scaling + conditional rows + sparse windows
    const dash = await buildApplicationDashboard(env.DB, orgId, appId, '1h', nowSec);
    expect(dash).not.toBeNull();
    // ABR 10x applied: 100 * 10 = 1000 requests, 5 * 10 = 50 errors (5% error rate)
    expect(dash!.summary.total_requests).toBe(1000);
    expect(dash!.summary.total_errors).toBe(50);
    expect(dash!.summary.error_rate_pct).toBe(5);
    // Quantiles converted µs -> ms and NOT scaled by ABR
    expect(dash!.summary.p99_cpu_ms).toBe(18.5);
    expect(dash!.summary.p99_wall_ms).toBe(80);
    // Conditional panels: D1, R2, AI visible; DO hidden (no DO bound/metrics)
    expect(dash!.panels.d1.visible).toBe(true);
    expect(dash!.panels.d1.top_slow_queries).toHaveLength(1);
    expect(dash!.panels.r2.visible).toBe(true);
    expect(dash!.panels.durable_objects.visible).toBe(false);
    expect(dash!.panels.workers_ai.visible).toBe(true);
    expect(dash!.panels.workers_ai.neuron_burn.total_neurons).toBe(1200);
    // Sparse window resolution: unpolled early bucket is null, polled zero-traffic bucket is 0
    expect(dash!.panels.core.traffic_and_errors.requests[0]).toBeNull();
    const lastIdx = dash!.panels.core.traffic_and_errors.requests.length - 1;
    expect(dash!.panels.core.traffic_and_errors.requests[lastIdx]).toBe(0);

    // Seed default rules + add webhook + insert 5 consecutive high-error minutes to trigger worker_error_spike
    const { ensureDefaultAlertRules } = await import('../src/services/discovery');
    await ensureDefaultAlertRules(env.DB, orgId, account.id);

    const webhookEnc = await encryptSecret('wh-secret', env.TOKEN_ENCRYPTION_KEY);
    await env.DB.prepare(
      `INSERT INTO webhooks (id, organization_id, name, url, format, secret_encrypted, secret_iv, min_severity, is_enabled, created_at, updated_at)
       VALUES (?, ?, 'Ops Hook', 'https://hooks.example.com/ops', 'generic', ?, ?, 'medium', 1, ?, ?)`
    )
      .bind(crypto.randomUUID(), orgId, webhookEnc.ciphertext, webhookEnc.iv, nowIsoStr, nowIsoStr)
      .run();

    const spikePoints = [];
    for (let i = 4; i >= 0; i--) {
      const ts = nowSec - i * 60;
      spikePoints.push(
        {
          organization_id: orgId,
          cf_account_record_id: account.id,
          account_id: CF_ACCOUNT_ID,
          app_id: appId,
          resource_type: 'worker' as const,
          resource_id: 'edge-api',
          metric_name: 'requests',
          bucket_ts: ts,
          metric_value: 200,
          tags_json: null,
        },
        {
          organization_id: orgId,
          cf_account_record_id: account.id,
          account_id: CF_ACCOUNT_ID,
          app_id: appId,
          resource_type: 'worker' as const,
          resource_id: 'edge-api',
          metric_name: 'errors',
          bucket_ts: ts,
          metric_value: 20, // 10% error rate > 2.0%
          tags_json: null,
        }
      );
    }
    await upsertMetricPoints(env.DB, spikePoints);

    const sentWebhooks: Array<{ url: string; sig: string | null; body: Record<string, unknown> }> = [];
    const webhookFetch: typeof fetch = async (input, init) => {
      const headers = new Headers(init?.headers);
      sentWebhooks.push({
        url: String(input),
        sig: headers.get('X-Datapup-Signature'),
        body: JSON.parse(String(init?.body || '{}')),
      });
      return new Response('ok', { status: 200 });
    };

    const eval1 = await evaluateAccountAlerts(env.DB, env, orgId, account.id, {
      nowSec,
      fetchFn: webhookFetch,
    });
    // Should open worker_error_spike (5m consecutive > 2%) AND d1_storage_warning (9.2GB / 10GB = 92% > 85%)
    expect(eval1.alerts_opened).toBeGreaterThanOrEqual(2);
    expect(eval1.webhooks_sent).toBeGreaterThanOrEqual(2);
    expect(sentWebhooks[0].sig).toMatch(/^sha256=[0-9a-f]{64}$/);

    // Recover worker error rate to 0% -> alert auto-resolves
    await upsertMetricPoints(env.DB, [
      {
        organization_id: orgId,
        cf_account_record_id: account.id,
        account_id: CF_ACCOUNT_ID,
        app_id: appId,
        resource_type: 'worker',
        resource_id: 'edge-api',
        metric_name: 'errors',
        bucket_ts: nowSec,
        metric_value: 0,
        tags_json: null,
      },
    ]);

    const eval2 = await evaluateAccountAlerts(env.DB, env, orgId, account.id, {
      nowSec,
      fetchFn: webhookFetch,
    });
    expect(eval2.alerts_resolved).toBeGreaterThanOrEqual(1);
  });

  it('chunks zone GraphQL queries at 10 zones max and isolates per-dataset GraphQL errors', async () => {
    const { orgId, account } = await setupOrgAndAccount();
    const nowSec = Math.floor(Date.now() / 1000 / 60) * 60;
    const nowIsoStr = new Date(nowSec * 1000).toISOString();
    const appId = crypto.randomUUID();

    const stmts = [
      env.DB.prepare(
        `INSERT INTO applications (id, organization_id, cf_account_record_id, name, script_name, is_shared_bucket, status, last_seen_at, created_at, updated_at)
         VALUES (?, ?, ?, 'multi-zone-app', 'multi-zone-app', 0, 'active', ?, ?, ?)`
      ).bind(appId, orgId, account.id, nowIsoStr, nowIsoStr, nowIsoStr),
      env.DB.prepare(
        `INSERT INTO discovered_resources (id, organization_id, cf_account_record_id, app_id, resource_type, resource_id, resource_name, match_confidence, status, last_seen_at, created_at, updated_at)
         VALUES (?, ?, ?, ?, 'durable_object', 'do-1', 'MyDO', 'high', 'active', ?, ?, ?)`
      ).bind(crypto.randomUUID(), orgId, account.id, appId, nowIsoStr, nowIsoStr, nowIsoStr),
    ];
    for (let z = 0; z < 15; z++) {
      stmts.push(
        env.DB.prepare(
          `INSERT INTO discovered_resources (id, organization_id, cf_account_record_id, app_id, resource_type, resource_id, resource_name, match_confidence, status, last_seen_at, created_at, updated_at)
           VALUES (?, ?, ?, ?, 'zone', ?, ?, 'low', 'active', ?, ?, ?)`
        ).bind(crypto.randomUUID(), orgId, account.id, appId, `zone-${z}`, `z${z}.example.com`, nowIsoStr, nowIsoStr, nowIsoStr)
      );
    }
    await env.DB.batch(stmts);

    const zoneBatchSizes: number[] = [];
    const mockFetch: typeof fetch = async (_input, init) => {
      const body = JSON.parse(String(init?.body || '{}')) as { query?: string; variables?: { zoneTags?: string[] } };
      if (body.query?.includes('DatapupFastZonesPoll')) {
        const tags = body.variables?.zoneTags || [];
        zoneBatchSizes.push(tags.length);
        return mockJson({ data: { viewer: { zones: tags.map((t) => ({ zoneTag: t, httpRequestsAdaptiveGroups: [] })) } } });
      }
      // Simulate durableObjectsPeriodicGroups failing while workersInvocationsAdaptive succeeds
      if (body.query?.includes('durableObjectsPeriodicGroups')) {
        return mockJson({ errors: [{ message: 'dataset unavailable on plan' }] }, 200);
      }
      if (body.query?.includes('workersInvocationsAdaptive')) {
        return mockJson({
          data: {
            viewer: {
              accounts: [
                {
                  workersInvocationsAdaptive: [
                    {
                      dimensions: { scriptName: 'multi-zone-app', datetimeMinute: nowIsoStr },
                      sum: { requests: 42, errors: 0, subrequests: 3 },
                      quantiles: { cpuTimeP50: 2, cpuTimeP99: 5, wallTimeP50: 10, wallTimeP99: 20 },
                      avg: { sampleInterval: 1 },
                    },
                  ],
                },
              ],
            },
          },
        });
      }
      return mockJson({ data: { viewer: { accounts: [{}] } } });
    };

    const res = await runFastPoll(env.DB, env, account, { fetchFn: mockFetch, nowSec });
    expect(zoneBatchSizes).toEqual([10, 5]);
    expect(res.status).toBe('partial');
    expect(res.points_written).toBeGreaterThan(0);
  });

  it('aggregates storage gauges per resource without 4x over-counting on 7d timeframe', async () => {
    const { orgId, account } = await setupOrgAndAccount();
    const hourTs = Math.floor(Date.now() / 1000 / 3600) * 3600;
    const nowIsoStr = new Date(hourTs * 1000).toISOString();
    const appId = crypto.randomUUID();

    await env.DB.prepare(
      `INSERT INTO applications (id, organization_id, cf_account_record_id, name, script_name, is_shared_bucket, status, last_seen_at, created_at, updated_at)
       VALUES (?, ?, ?, 'gauge-app', 'gauge-app', 0, 'active', ?, ?, ?)`
    )
      .bind(appId, orgId, account.id, nowIsoStr, nowIsoStr, nowIsoStr)
      .run();

    // Four 15-minute polls of db-1 within the same hour (1 GB each) + one poll of db-2 (2 GB)
    await upsertMetricPoints(env.DB, [
      ...[0, 900, 1800, 2700].map((offset) => ({
        organization_id: orgId,
        cf_account_record_id: account.id,
        account_id: CF_ACCOUNT_ID,
        app_id: appId,
        resource_type: 'd1' as const,
        resource_id: 'db-1',
        metric_name: 'database_size_bytes',
        bucket_ts: hourTs + offset,
        metric_value: 1_000_000_000,
        tags_json: null,
      })),
      {
        organization_id: orgId,
        cf_account_record_id: account.id,
        account_id: CF_ACCOUNT_ID,
        app_id: appId,
        resource_type: 'd1' as const,
        resource_id: 'db-2',
        metric_name: 'database_size_bytes',
        bucket_ts: hourTs + 900,
        metric_value: 2_000_000_000,
        tags_json: null,
      },
    ]);

    const dash = await buildApplicationDashboard(env.DB, orgId, appId, '7d', hourTs + 3000);
    expect(dash).not.toBeNull();
    // Must be latest(db-1) + latest(db-2) = 3 GB, NOT 4 * 1 GB + 2 GB = 6 GB
    expect(dash!.panels.d1.latency_and_footprint.latest_size_bytes).toBe(3_000_000_000);
  });

  it('auto-resolves stale firing alerts on zero traffic and enforces min_increase_pct on DO memory creep', async () => {
    const { orgId, account } = await setupOrgAndAccount();
    const { ensureDefaultAlertRules } = await import('../src/services/discovery');
    await ensureDefaultAlertRules(env.DB, orgId, account.id);

    const baseHour = Math.floor(Date.now() / 1000 / 3600) * 3600;
    const nowIsoStr = new Date(baseHour * 1000).toISOString();
    const appId = crypto.randomUUID();
    await env.DB.prepare(
      `INSERT INTO applications (id, organization_id, cf_account_record_id, name, script_name, is_shared_bucket, status, last_seen_at, created_at, updated_at)
       VALUES (?, ?, ?, 'creep-app', 'creep-app', 0, 'active', ?, ?, ?)`
    )
      .bind(appId, orgId, account.id, nowIsoStr, nowIsoStr, nowIsoStr)
      .run();

    // 1. Trigger worker_error_spike at baseHour
    const pts = [];
    for (let i = 4; i >= 0; i--) {
      const ts = baseHour - i * 60;
      pts.push(
        {
          organization_id: orgId,
          cf_account_record_id: account.id,
          account_id: CF_ACCOUNT_ID,
          app_id: appId,
          resource_type: 'worker' as const,
          resource_id: 'creep-app',
          metric_name: 'requests',
          bucket_ts: ts,
          metric_value: 100,
          tags_json: null,
        },
        {
          organization_id: orgId,
          cf_account_record_id: account.id,
          account_id: CF_ACCOUNT_ID,
          app_id: appId,
          resource_type: 'worker' as const,
          resource_id: 'creep-app',
          metric_name: 'errors',
          bucket_ts: ts,
          metric_value: 20,
          tags_json: null,
        }
      );
    }
    // 2. DO memory creep below 5% jitter (100 MiB -> 101 MiB -> 102 MiB = +2%) -> must NOT fire
    const mib = 1024 * 1024;
    pts.push(
      {
        organization_id: orgId,
        cf_account_record_id: account.id,
        account_id: CF_ACCOUNT_ID,
        app_id: appId,
        resource_type: 'durable_object' as const,
        resource_id: 'do-jitter',
        metric_name: 'memory_p99_bytes',
        bucket_ts: baseHour - 2 * 3600,
        metric_value: 100 * mib,
        tags_json: null,
      },
      {
        organization_id: orgId,
        cf_account_record_id: account.id,
        account_id: CF_ACCOUNT_ID,
        app_id: appId,
        resource_type: 'durable_object' as const,
        resource_id: 'do-jitter',
        metric_name: 'memory_p99_bytes',
        bucket_ts: baseHour - 3600,
        metric_value: 101 * mib,
        tags_json: null,
      },
      {
        organization_id: orgId,
        cf_account_record_id: account.id,
        account_id: CF_ACCOUNT_ID,
        app_id: appId,
        resource_type: 'durable_object' as const,
        resource_id: 'do-jitter',
        metric_name: 'memory_p99_bytes',
        bucket_ts: baseHour,
        metric_value: 102 * mib,
        tags_json: null,
      },
      // Real leak (+25%: 100 -> 112 -> 125 MiB) -> MUST fire
      {
        organization_id: orgId,
        cf_account_record_id: account.id,
        account_id: CF_ACCOUNT_ID,
        app_id: appId,
        resource_type: 'durable_object' as const,
        resource_id: 'do-leak',
        metric_name: 'memory_p99_bytes',
        bucket_ts: baseHour - 2 * 3600,
        metric_value: 100 * mib,
        tags_json: null,
      },
      {
        organization_id: orgId,
        cf_account_record_id: account.id,
        account_id: CF_ACCOUNT_ID,
        app_id: appId,
        resource_type: 'durable_object' as const,
        resource_id: 'do-leak',
        metric_name: 'memory_p99_bytes',
        bucket_ts: baseHour - 3600,
        metric_value: 112 * mib,
        tags_json: null,
      },
      {
        organization_id: orgId,
        cf_account_record_id: account.id,
        account_id: CF_ACCOUNT_ID,
        app_id: appId,
        resource_type: 'durable_object' as const,
        resource_id: 'do-leak',
        metric_name: 'memory_p99_bytes',
        bucket_ts: baseHour,
        metric_value: 125 * mib,
        tags_json: null,
      }
    );
    await upsertMetricPoints(env.DB, pts);

    const eval1 = await evaluateAccountAlerts(env.DB, env, orgId, account.id, { nowSec: baseHour });
    expect(eval1.alerts_opened).toBe(2); // worker_error_spike + do-leak (NOT do-jitter)

    const firingRows = await env.DB.prepare(
      `SELECT rule_key, resource_id FROM alert_events WHERE organization_id = ? AND status = 'firing'`
    )
      .bind(orgId)
      .all<{ rule_key: string; resource_id: string }>();
    expect(firingRows.results.map((r) => r.resource_id).sort()).toEqual(['creep-app', 'do-leak']);

    // Advance 30 minutes with zero traffic -> stale worker_error_spike alert auto-resolves
    const eval2 = await evaluateAccountAlerts(env.DB, env, orgId, account.id, { nowSec: baseHour + 1800 });
    expect(eval2.alerts_resolved).toBeGreaterThanOrEqual(1);

    const workerAlert = await env.DB.prepare(
      `SELECT status FROM alert_events WHERE organization_id = ? AND resource_id = 'creep-app'`
    )
      .bind(orgId)
      .first<{ status: string }>();
    expect(workerAlert?.status).toBe('resolved');
  });

  it('fails closed when webhook secret decryption fails without sending unsigned requests', async () => {
    const { orgId } = await setupOrgAndAccount();
    const whId = crypto.randomUUID();
    const now = new Date().toISOString();
    await env.DB.prepare(
      `INSERT INTO webhooks (id, organization_id, name, url, format, secret_encrypted, secret_iv, min_severity, is_enabled, created_at, updated_at)
       VALUES (?, ?, 'Corrupt Hook', 'https://hooks.example.com/corrupt', 'generic', 'not-valid-b64', 'bad-iv', 'low', 1, ?, ?)`
    )
      .bind(whId, orgId, now, now)
      .run();

    const row = await env.DB.prepare(`SELECT * FROM webhooks WHERE id = ?`).bind(whId).first<Record<string, unknown>>();
    let called = false;
    const spyFetch: typeof fetch = async () => {
      called = true;
      return new Response('ok', { status: 200 });
    };

    const res = await dispatchWebhook(
      env.DB,
      env,
      row!,
      {
        event_type: 'webhook.test',
        severity: 'low',
        rule_name: 'Test',
        summary: 'Test',
        triggered_at: now,
      },
      spyFetch
    );
    expect(res.ok).toBe(false);
    expect(res.error).toContain('decrypt');
    expect(called).toBe(false);
  });

  it('paginates Cloudflare REST endpoints and prunes expired telemetry', async () => {
    const paginatedFetch: typeof fetch = async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url.includes('/d1/database?page=2')) {
        return mockJson({
          success: true,
          result: [{ uuid: 'db-page-2', name: 'second-db' }],
          result_info: { page: 2, total_pages: 2 },
        });
      }
      if (url.endsWith('/d1/database')) {
        return mockJson({
          success: true,
          result: [{ uuid: 'db-page-1', name: 'first-db' }],
          result_info: { page: 1, total_pages: 2 },
        });
      }
      if (url.includes('/r2/buckets?cursor=cur-2')) {
        return mockJson({
          success: true,
          result: { buckets: [{ name: 'bucket-page-2' }] },
          result_info: {},
        });
      }
      if (url.endsWith('/r2/buckets')) {
        return mockJson({
          success: true,
          result: { buckets: [{ name: 'bucket-page-1' }] },
          result_info: { cursor: 'cur-2' },
        });
      }
      return mockJson({ success: false }, 404);
    };

    const client = new CloudflareClient('tok', paginatedFetch);
    const d1 = await client.listD1Databases(CF_ACCOUNT_ID);
    expect(d1.ok).toBe(true);
    expect(d1.databases.map((d) => d.uuid)).toEqual(['db-page-1', 'db-page-2']);

    const r2 = await client.listR2Buckets(CF_ACCOUNT_ID);
    expect(r2.ok).toBe(true);
    expect(r2.buckets.map((b) => b.name)).toEqual(['bucket-page-1', 'bucket-page-2']);

    // Retention pruning check
    const { orgId, account } = await setupOrgAndAccount();
    const nowSec = Math.floor(Date.now() / 1000);
    const oldTs = nowSec - 45 * 86400;
    const recentTs = nowSec - 600;
    const appId = crypto.randomUUID();
    const nowIsoStr = new Date(nowSec * 1000).toISOString();

    await env.DB.prepare(
      `INSERT INTO applications (id, organization_id, cf_account_record_id, name, script_name, is_shared_bucket, status, last_seen_at, created_at, updated_at)
       VALUES (?, ?, ?, 'prune-app', 'prune-app', 0, 'active', ?, ?, ?)`
    )
      .bind(appId, orgId, account.id, nowIsoStr, nowIsoStr, nowIsoStr)
      .run();

    await upsertMetricPoints(env.DB, [
      {
        organization_id: orgId,
        cf_account_record_id: account.id,
        account_id: CF_ACCOUNT_ID,
        app_id: appId,
        resource_type: 'worker',
        resource_id: 'prune-app',
        metric_name: 'requests',
        bucket_ts: oldTs,
        metric_value: 10,
        tags_json: null,
      },
      {
        organization_id: orgId,
        cf_account_record_id: account.id,
        account_id: CF_ACCOUNT_ID,
        app_id: appId,
        resource_type: 'worker',
        resource_id: 'prune-app',
        metric_name: 'requests',
        bucket_ts: recentTs,
        metric_value: 20,
        tags_json: null,
      },
    ]);

    await pruneOldTelemetry(env.DB, nowSec);
    const remaining = await env.DB.prepare(
      `SELECT bucket_ts FROM metric_points WHERE organization_id = ? AND resource_id = 'prune-app'`
    )
      .bind(orgId)
      .all<{ bucket_ts: number }>();
    expect(remaining.results.map((r) => r.bucket_ts)).toEqual([recentTs]);
  });

  it('queries live Workers Observability logs, deduplicates hourly error fingerprints, enriches alerts, and handles missing permissions gracefully', async () => {
    const { orgId, account } = await setupOrgAndAccount();
    const { ensureDefaultAlertRules } = await import('../src/services/discovery');
    await ensureDefaultAlertRules(env.DB, orgId, account.id);

    const nowSec = Math.floor(Date.now() / 1000 / 60) * 60;
    const nowMs = nowSec * 1000;
    const nowIsoStr = new Date(nowMs).toISOString();
    const appId = crypto.randomUUID();
    const sharedAppId = crypto.randomUUID();

    await env.DB.batch([
      env.DB.prepare(
        `INSERT INTO applications (id, organization_id, cf_account_record_id, name, script_name, is_shared_bucket, status, last_seen_at, created_at, updated_at)
         VALUES (?, ?, ?, 'checkout-worker', 'checkout-worker', 0, 'active', ?, ?, ?)`
      ).bind(appId, orgId, account.id, nowIsoStr, nowIsoStr, nowIsoStr),
      env.DB.prepare(
        `INSERT INTO applications (id, organization_id, cf_account_record_id, name, script_name, is_shared_bucket, status, last_seen_at, created_at, updated_at)
         VALUES (?, ?, ?, 'Account Shared Infrastructure', '__shared__', 1, 'active', ?, ?, ?)`
      ).bind(sharedAppId, orgId, account.id, nowIsoStr, nowIsoStr, nowIsoStr),
    ]);

    // 1. Verify template normalization collapses UUIDs and large numbers into the same fingerprint
    const t1 = normalizeErrorTemplate('D1_ERROR: user 550e8400-e29b-41d4-a716-446655440000 failed on order 982341');
    const t2 = normalizeErrorTemplate('D1_ERROR: user 123e4567-e89b-12d3-a456-426614174000 failed on order 112233');
    expect(t1).toBe(t2);
    expect(await computeErrorFingerprint('D1_ERROR: user 550e8400-e29b-41d4-a716-446655440000', 'exception')).toBe(
      await computeErrorFingerprint('D1_ERROR: user 123e4567-e89b-12d3-a456-426614174000', 'exception')
    );

    // 2. Sync deduplicated hourly error groups via mocked Workers Observability API
    const obsFetch: typeof fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url.endsWith(`/accounts/${CF_ACCOUNT_ID}/workers/observability/telemetry/query`)) {
        const payload = JSON.parse(String(init?.body || '{}')) as {
          parameters?: { filters?: Array<{ key: string; value?: unknown }> };
        };
        const filters = payload.parameters?.filters || [];
        const isExceptionQuery = filters.some((f) => f.key === '$workers.outcome');
        if (isExceptionQuery) {
          return mockJson({
            success: true,
            result: {
              events: {
                events: [
                  {
                    timestamp: nowMs - 10_000,
                    $metadata: { id: 'ev-1', service: 'checkout-worker', requestId: 'req-1' },
                    $workers: {
                      outcome: 'exception',
                      eventType: 'fetch',
                      cpuTimeMs: 4.5,
                      wallTimeMs: 22.1,
                      exceptions: [{ name: 'TypeError', message: 'Cannot read properties of undefined for user 550e8400-e29b-41d4-a716-446655440000' }],
                      event: { request: { method: 'POST', url: 'https://api.example.com/checkout' }, response: { status: 500 } },
                    },
                  },
                  {
                    timestamp: nowMs - 5_000,
                    $metadata: { id: 'ev-2', service: 'checkout-worker', requestId: 'req-2' },
                    $workers: {
                      outcome: 'exception',
                      eventType: 'fetch',
                      exceptions: [{ name: 'TypeError', message: 'Cannot read properties of undefined for user 123e4567-e89b-12d3-a456-426614174000' }],
                      event: { request: { method: 'POST', url: 'https://api.example.com/checkout' }, response: { status: 500 } },
                    },
                  },
                ],
              },
            },
          });
        }
        return mockJson({
          success: true,
          result: {
            events: {
              events: [
                {
                  timestamp: nowMs - 2_000,
                  $metadata: { id: 'ev-3', service: 'checkout-worker', level: 'error', message: 'Stripe webhook signature invalid' },
                  $workers: { eventType: 'fetch', outcome: 'ok', cpuTimeMs: 2.0 },
                },
                // Duplicate ev-1 across both queries should NOT double-count
                {
                  timestamp: nowMs - 10_000,
                  $metadata: { id: 'ev-1', service: 'checkout-worker', level: 'error', message: 'TypeError: Cannot read properties of undefined for user 550e8400-e29b-41d4-a716-446655440000' },
                  $workers: { outcome: 'exception', eventType: 'fetch' },
                },
              ],
            },
          },
        });
      }
      return mockJson({ success: false }, 404);
    };

    const syncRes = await syncAccountErrorGroups(env.DB, env, account, { fetchFn: obsFetch, nowSec });
    expect(syncRes.groups_written).toBe(2); // TypeError (2 hits collapsed) + Stripe webhook (1 hit)

    // 3. Dashboard includes recent_errors
    const dash = await buildApplicationDashboard(env.DB, orgId, appId, '1h', nowSec);
    expect(dash!.panels.logs.recent_errors).toHaveLength(2);
    expect(dash!.panels.logs.recent_errors[0].occurrence_count).toBe(2);
    expect(dash!.panels.logs.recent_errors[0].message).toContain('TypeError');

    // 4. Live logs proxy returns normalized events + grouped errors; non-worker returns available:false
    const liveRes = await fetchApplicationLiveLogs(env.DB, env, orgId, appId, {
      timeframe: '1h',
      level: 'all',
      nowSec,
      fetchFn: obsFetch,
    });
    expect(liveRes?.available).toBe(true);
    expect(liveRes?.events.length).toBeGreaterThan(0);
    expect(liveRes?.error_groups).toHaveLength(2);

    const sharedLive = await fetchApplicationLiveLogs(env.DB, env, orgId, sharedAppId, {
      timeframe: '1h',
      nowSec,
      fetchFn: obsFetch,
    });
    expect(sharedLive?.available).toBe(false);

    // 5. worker_error_spike alert summary is enriched with the top error message
    const spikePts = [];
    for (let i = 4; i >= 0; i--) {
      spikePts.push(
        {
          organization_id: orgId,
          cf_account_record_id: account.id,
          account_id: CF_ACCOUNT_ID,
          app_id: appId,
          resource_type: 'worker' as const,
          resource_id: 'checkout-worker',
          metric_name: 'requests',
          bucket_ts: nowSec - i * 60,
          metric_value: 100,
          tags_json: null,
        },
        {
          organization_id: orgId,
          cf_account_record_id: account.id,
          account_id: CF_ACCOUNT_ID,
          app_id: appId,
          resource_type: 'worker' as const,
          resource_id: 'checkout-worker',
          metric_name: 'errors',
          bucket_ts: nowSec - i * 60,
          metric_value: 15,
          tags_json: null,
        }
      );
    }
    await upsertMetricPoints(env.DB, spikePts);
    await evaluateAccountAlerts(env.DB, env, orgId, account.id, { nowSec });

    const alertRow = await env.DB.prepare(
      `SELECT summary FROM alert_events WHERE organization_id = ? AND resource_id = 'checkout-worker' AND status = 'firing'`
    )
      .bind(orgId)
      .first<{ summary: string }>();
    expect(alertRow?.summary).toContain('Top error: TypeError');
    expect(alertRow?.summary).toContain('(2x)');

    // 6. Missing Workers Observability permission fails softly without throwing
    const forbiddenFetch: typeof fetch = async () =>
      mockJson({ success: false, errors: [{ code: 10000, message: 'Authentication error: missing Workers Observability permission' }] }, 403);

    const permLive = await fetchApplicationLiveLogs(env.DB, env, orgId, appId, {
      timeframe: '1h',
      nowSec,
      fetchFn: forbiddenFetch,
    });
    expect(permLive?.available).toBe(false);
    expect(permLive?.permission_missing).toBe(true);

    const permSync = await syncAccountErrorGroups(env.DB, env, account, { fetchFn: forbiddenFetch, nowSec });
    expect(permSync.permission_missing).toBe(true);
    expect(permSync.groups_written).toBe(0);
  });

  it('generates, parses, caches, and falls back cleanly for dashboard AI telemetry summaries', async () => {
    const { orgId, account } = await setupOrgAndAccount();
    const nowSec = Math.floor(Date.now() / 1000 / 60) * 60;
    const nowIsoStr = new Date(nowSec * 1000).toISOString();
    const appId = crypto.randomUUID();

    await env.DB.prepare(
      `INSERT INTO applications (id, organization_id, cf_account_record_id, name, script_name, is_shared_bucket, status, last_seen_at, created_at, updated_at)
       VALUES (?, ?, ?, 'ai-dash-app', 'ai-dash-app', 0, 'active', ?, ?, ?)`
    )
      .bind(appId, orgId, account.id, nowIsoStr, nowIsoStr, nowIsoStr)
      .run();

    await upsertMetricPoints(env.DB, [
      {
        organization_id: orgId,
        cf_account_record_id: account.id,
        account_id: CF_ACCOUNT_ID,
        app_id: appId,
        resource_type: 'worker',
        resource_id: 'ai-dash-app',
        metric_name: 'requests',
        bucket_ts: nowSec,
        metric_value: 500,
        tags_json: null,
      },
      {
        organization_id: orgId,
        cf_account_record_id: account.id,
        account_id: CF_ACCOUNT_ID,
        app_id: appId,
        resource_type: 'worker',
        resource_id: 'ai-dash-app',
        metric_name: 'errors',
        bucket_ts: nowSec,
        metric_value: 2,
        tags_json: null,
      },
      {
        organization_id: orgId,
        cf_account_record_id: account.id,
        account_id: CF_ACCOUNT_ID,
        app_id: appId,
        resource_type: 'worker',
        resource_id: 'ai-dash-app',
        metric_name: 'cpu_time_p99',
        bucket_ts: nowSec,
        metric_value: 6.4,
        tags_json: null,
      },
      {
        organization_id: orgId,
        cf_account_record_id: account.id,
        account_id: CF_ACCOUNT_ID,
        app_id: appId,
        resource_type: 'worker',
        resource_id: 'ai-dash-app',
        metric_name: 'wall_time_p99',
        bucket_ts: nowSec,
        metric_value: 45.0,
        tags_json: null,
      },
    ]);

    // 1. Parser handles fenced JSON and rejects invalid payloads
    const parsed = parseAiSummaryResponse(
      '```json\n{"status":"healthy","headline":"Running smoothly","summary":"Low error rate.","insights":["CPU is fast."]}\n```'
    );
    expect(parsed).toEqual({
      status: 'healthy',
      headline: 'Running smoothly',
      summary: 'Low error rate.',
      insights: ['CPU is fast.'],
    });
    expect(parseAiSummaryResponse('not json')).toBeNull();

    // 2. Mock Workers AI binding -> calls AI once, caches on second call, refreshes on force:true
    let aiCalls = 0;
    const mockEnv = {
      ...env,
      AI: {
        run: async () => {
          aiCalls++;
          return {
            response: JSON.stringify({
              status: 'healthy',
              headline: 'Cloudflare application is healthy with 0.4% error rate',
              summary: 'The Worker handled 500 requests in the last hour with fast 6.4 ms P99 CPU time.',
              insights: [
                'Wall time (45 ms) is higher than CPU time (6.4 ms), indicating I/O wait rather than compute bottlenecks.',
                'Error rate of 0.40% is well within normal thresholds.',
              ],
            }),
          };
        },
      } as unknown as Ai,
    };

    const res1 = await generateDashboardAiSummary(env.DB, mockEnv, orgId, appId, '1h', { nowSec });
    expect(res1?.source).toBe('workers_ai');
    expect(res1?.cached).toBe(false);
    expect(res1?.status).toBe('healthy');
    expect(res1?.headline).toBe('ai-dash-app is healthy with 0.4% error rate');
    expect(aiCalls).toBe(1);

    const res2 = await generateDashboardAiSummary(env.DB, mockEnv, orgId, appId, '1h', { nowSec: nowSec + 30 });
    expect(res2?.cached).toBe(true);
    expect(aiCalls).toBe(1);

    const res3 = await generateDashboardAiSummary(env.DB, mockEnv, orgId, appId, '1h', {
      force: true,
      nowSec: nowSec + 30,
    });
    expect(res3?.cached).toBe(false);
    expect(aiCalls).toBe(2);

    // 3. Fallback summary works cleanly when AI binding is absent
    const fallbackEnv = { ...env, AI: undefined };
    const fb = await generateDashboardAiSummary(env.DB, fallbackEnv, orgId, appId, '6h', { nowSec });
    expect(fb?.source).toBe('fallback');
    expect(fb?.insights.length).toBeGreaterThan(0);
    expect(fb?.summary).toContain('ai-dash-app');
  });
});
