import { applyD1Migrations, env, SELF } from 'cloudflare:test';
import { beforeAll, describe, expect, it } from 'vitest';
import { hashPassword } from '../src/auth/password';
import { decryptSecret, encryptSecret, signHmacSha256 } from '../src/crypto/tokenCrypto';

const ADMIN_EMAIL = 'admin@datapup.io';
const ADMIN_PASS = 'admin123';
const BASE = 'http://localhost';

async function seedAdmin() {
  const hash = await hashPassword(ADMIN_PASS);
  await env.DB.prepare(
    `INSERT OR IGNORE INTO users (id, email, password_hash, role, first_name, last_name, is_active, must_change_password)
     VALUES ('00000000-0000-4000-8000-000000000001', ?, ?, 'system_admin', 'System', 'Administrator', 1, 0)`
  )
    .bind(ADMIN_EMAIL, hash)
    .run();
}

async function loginAs(email: string, password: string, headers: Record<string, string> = {}) {
  const res = await SELF.fetch(`${BASE}/api/v1/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...headers },
    body: JSON.stringify({ email, password }),
  });
  const body = (await res.json()) as { access_token?: string; user?: Record<string, unknown>; error?: string };
  const setCookie = res.headers.get('set-cookie') || '';
  const match = setCookie.match(/refresh_token=([^;]+)/);
  return { res, body, refreshCookie: match ? `refresh_token=${match[1]}` : '' };
}

async function call<T = any>(
  path: string,
  opts: { token?: string; method?: string; body?: unknown; headers?: Record<string, string> } = {}
): Promise<{ status: number; body: T }> {
  const headers: Record<string, string> = { 'Content-Type': 'application/json', ...opts.headers };
  if (opts.token) headers.Authorization = `Bearer ${opts.token}`;
  const res = await SELF.fetch(`${BASE}/api/v1${path}`, {
    method: opts.method ?? (opts.body !== undefined ? 'POST' : 'GET'),
    headers,
    body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
  });
  const text = await res.text();
  return { status: res.status, body: (text ? JSON.parse(text) : null) as T };
}

let orgSeq = 0;
async function registerOrg(name: string) {
  const { body: adminLogin } = await loginAs(ADMIN_EMAIL, ADMIN_PASS);
  const adminToken = adminLogin.access_token!;
  const inviteRes = await call<{ id: string; code: string }>('/system/invites', {
    token: adminToken,
    body: { note: name },
  });
  expect(inviteRes.status).toBe(201);

  const email = `orgadmin${++orgSeq}-${Date.now()}@example.com`;
  const password = 'OrgAdmin!Pass1';
  const regRes = await call<{ access_token: string; user: { id: string; organization_id: string; role: string } }>(
    '/auth/register',
    {
      headers: { 'cf-connecting-ip': `198.51.100.${(orgSeq % 250) + 1}` },
      body: {
        invite_code: inviteRes.body.code,
        organization_name: name,
        first_name: 'Org',
        last_name: 'Admin',
        email,
        password,
      },
    }
  );
  expect(regRes.status).toBe(200);
  return {
    adminToken,
    token: regRes.body.access_token,
    user: regRes.body.user,
    orgId: regRes.body.user.organization_id,
    email,
    password,
  };
}

describe('Datapup Multi-Tenant Auth, RBAC & Crypto', () => {
  beforeAll(async () => {
    await applyD1Migrations(env.DB, env.TEST_MIGRATIONS);
    await seedAdmin();
  });

  it('returns healthy status from /health', async () => {
    const res = await SELF.fetch(`${BASE}/health`);
    expect(res.status).toBe(200);
    const body = (await res.json()) as { status: string; database: string };
    expect(body).toEqual({ status: 'ok', database: 'connected' });
  });

  it('encrypts and decrypts secrets with AES-256-GCM and signs HMAC-SHA256', async () => {
    const plaintext = 'cf_token_super_secret_12345';
    const enc = await encryptSecret(plaintext, env.TOKEN_ENCRYPTION_KEY);
    expect(enc.ciphertext).not.toContain(plaintext);
    expect(enc.iv.length).toBeGreaterThan(10);
    const dec = await decryptSecret(enc.ciphertext, enc.iv, env.TOKEN_ENCRYPTION_KEY);
    expect(dec).toBe(plaintext);

    const sig1 = await signHmacSha256('{"hello":"world"}', 'my-secret');
    const sig2 = await signHmacSha256('{"hello":"world"}', 'my-secret');
    expect(sig1).toBe(sig2);
    expect(sig1).toMatch(/^[0-9a-f]{64}$/);
  });

  it('enforces system_admin vs org_admin vs user roles and tenant isolation', async () => {
    const orgA = await registerOrg('Alpha Cloud');
    const orgB = await registerOrg('Beta Cloud');

    // System admin cannot access organization monitoring routes
    const sysApps = await call('/applications', { token: orgA.adminToken });
    expect(sysApps.status).toBe(403);

    // Org admin cannot access /system routes
    const orgSys = await call('/system/organizations', { token: orgA.token });
    expect(orgSys.status).toBe(403);

    // Org A admin creates a read-only member user
    const memberEmail = `viewer-${Date.now()}@alpha.io`;
    const memberPass = 'Viewer!Pass1';
    const createMember = await call<{ id: string; role: string }>('/organization/users', {
      token: orgA.token,
      body: {
        email: memberEmail,
        password: memberPass,
        first_name: 'Read',
        last_name: 'Only',
        role: 'user',
      },
    });
    expect(createMember.status).toBe(201);
    expect(createMember.body.role).toBe('user');

    // Member logs in, completes mandatory initial password change, then can read org endpoints
    // but cannot mutate org users or webhooks
    const memberLogin = await loginAs(memberEmail, memberPass);
    expect(memberLogin.res.status).toBe(200);
    const memberToken = memberLogin.body.access_token!;

    const memberPwChange = await call('/auth/password', {
      token: memberToken,
      method: 'PUT',
      body: { current_password: memberPass, new_password: 'Viewer!Pass2' },
    });
    expect(memberPwChange.status).toBe(204);

    expect((await call('/applications', { token: memberToken })).status).toBe(200);
    expect((await call('/accounts', { token: memberToken })).status).toBe(200);
    expect((await call('/alerts/events', { token: memberToken })).status).toBe(200);
    expect((await call('/organization/users', { token: memberToken })).status).toBe(403);

    const memberCreateWebhook = await call('/webhooks', {
      token: memberToken,
      body: { name: 'Blocked', url: 'https://hooks.example.com/blocked' },
    });
    expect(memberCreateWebhook.status).toBe(403);

    // Org A creates a webhook; Org B cannot see or delete it
    const whRes = await call<{ id: string }>('/webhooks', {
      token: orgA.token,
      body: { name: 'Alpha Hook', url: 'https://hooks.example.com/alpha', format: 'slack' },
    });
    expect(whRes.status).toBe(201);

    const orgBWebhooks = await call<Array<{ id: string }>>('/webhooks', { token: orgB.token });
    expect(orgBWebhooks.status).toBe(200);
    expect(orgBWebhooks.body).toHaveLength(0);

    const crossDelete = await call(`/webhooks/${whRes.body.id}`, {
      token: orgB.token,
      method: 'DELETE',
    });
    expect(crossDelete.status).toBe(404);

    // Guardrail: cannot delete or demote the last active org_admin
    const demoteSelf = await call(`/organization/users/${orgA.user.id}`, {
      token: orgA.token,
      method: 'PUT',
      body: { role: 'user' },
    });
    expect(demoteSelf.status).toBe(400);

    // System admin support actions: list members & reset password
    const membersRes = await call<Array<{ id: string }>>(`/system/organizations/${orgA.orgId}/members`, {
      token: orgA.adminToken,
    });
    expect(membersRes.status).toBe(200);
    expect(membersRes.body.length).toBe(2);

    const resetRes = await call<{ temporary_password: string }>(
      `/system/organizations/${orgA.orgId}/members/${createMember.body.id}/reset-password`,
      { token: orgA.adminToken, method: 'POST' }
    );
    expect(resetRes.status).toBe(200);
    expect(resetRes.body.temporary_password.length).toBeGreaterThanOrEqual(12);
  });

  it('rotates refresh tokens and rejects reuse', async () => {
    const org = await registerOrg('Refresh Org');
    const login = await loginAs(org.email, org.password);
    expect(login.refreshCookie).toContain('refresh_token=');

    const refresh1 = await SELF.fetch(`${BASE}/api/v1/auth/refresh`, {
      method: 'POST',
      headers: { Cookie: login.refreshCookie },
    });
    expect(refresh1.status).toBe(200);

    // Reusing old refresh token must fail
    const replay = await SELF.fetch(`${BASE}/api/v1/auth/refresh`, {
      method: 'POST',
      headers: { Cookie: login.refreshCookie },
    });
    expect(replay.status).toBe(401);
  });

  it('enforces must_change_password on protected API routes until password is updated', async () => {
    const org = await registerOrg('ForceChange Org');
    const resetRes = await call<{ temporary_password: string }>(
      `/system/organizations/${org.orgId}/members/${org.user.id}/reset-password`,
      { token: org.adminToken, method: 'POST' }
    );
    expect(resetRes.status).toBe(200);

    const tempLogin = await loginAs(org.email, resetRes.body.temporary_password);
    expect(tempLogin.res.status).toBe(200);
    const tempToken = tempLogin.body.access_token!;

    // Protected endpoints must return 403 while must_change_password = 1
    const blockedApps = await call<{ error: string }>('/applications', { token: tempToken });
    expect(blockedApps.status).toBe(403);
    expect(blockedApps.body.error).toContain('password change required');

    // /auth/me and /auth/password remain accessible
    expect((await call('/auth/me', { token: tempToken })).status).toBe(200);
    const changeRes = await call('/auth/password', {
      token: tempToken,
      method: 'PUT',
      body: {
        current_password: resetRes.body.temporary_password,
        new_password: 'NewStrong!Password2',
      },
    });
    expect(changeRes.status).toBe(204);

    // After password change, protected endpoints succeed
    expect((await call('/applications', { token: tempToken })).status).toBe(200);
  });

  it('blocks SSRF webhook URLs and validates alert rule config keys', async () => {
    const org = await registerOrg('SSRF Guard Org');
    const badUrls = [
      'http://hooks.example.com/insecure',
      'https://localhost/hook',
      'https://127.0.0.1/hook',
      'https://169.254.169.254/latest/meta-data',
      'https://10.0.0.5/internal',
      'https://192.168.1.10/hook',
      'https://[::1]/hook',
      'https://user:pass@hooks.example.com/creds',
      'https://datapup.io/api/v1/health',
      'https://metadata.internal/hook',
    ];
    for (const url of badUrls) {
      const res = await call('/webhooks', {
        token: org.token,
        body: { name: 'Bad Hook', url },
      });
      expect(res.status, `expected 400 for ${url}`).toBe(400);
    }

    // Seed an alert rule and verify config validation
    const ruleId = crypto.randomUUID();
    const now = new Date().toISOString();
    await env.DB.prepare(
      `INSERT INTO alert_rules (
         id, organization_id, rule_key, name, metric_target, severity, threshold_value, window_minutes,
         config_json, is_enabled, created_at, updated_at
       ) VALUES (?, ?, 'worker_error_spike', 'Worker Errors', 'worker', 'high', 2, 5, '{"min_requests":10}', 1, ?, ?)`
    )
      .bind(ruleId, org.orgId, now, now)
      .run();

    const badConfig1 = await call(`/alerts/rules/${ruleId}`, {
      token: org.token,
      method: 'PUT',
      body: { config: { unknown_key: 123 } },
    });
    expect(badConfig1.status).toBe(400);

    const badConfig2 = await call(`/alerts/rules/${ruleId}`, {
      token: org.token,
      method: 'PUT',
      body: { config: { min_requests: -10 } },
    });
    expect(badConfig2.status).toBe(400);

    const goodConfig = await call<{ config: { min_requests: number } }>(`/alerts/rules/${ruleId}`, {
      token: org.token,
      method: 'PUT',
      body: { config: { min_requests: 25 } },
    });
    expect(goodConfig.status).toBe(200);
    expect(goodConfig.body.config.min_requests).toBe(25);
  });

  it('rejects worker anchor reassignment and migrates historical telemetry on D1 reassignment', async () => {
    const org = await registerOrg('Reassign Org');
    const now = new Date().toISOString();
    const acctId = crypto.randomUUID();
    const appA = crypto.randomUUID();
    const appB = crypto.randomUUID();
    const workerResId = crypto.randomUUID();
    const d1ResId = crypto.randomUUID();
    const enc = await encryptSecret('tok', env.TOKEN_ENCRYPTION_KEY);

    await env.DB.batch([
      env.DB.prepare(
        `INSERT INTO cloudflare_accounts (id, organization_id, name, cf_account_id, encrypted_token, token_iv, token_status, permissions_json, is_enabled, created_at, updated_at)
         VALUES (?, ?, 'Acct', '11111111111111111111111111111111', ?, ?, 'valid', '{}', 1, ?, ?)`
      ).bind(acctId, org.orgId, enc.ciphertext, enc.iv, now, now),
      env.DB.prepare(
        `INSERT INTO applications (id, organization_id, cf_account_record_id, name, script_name, is_shared_bucket, status, last_seen_at, created_at, updated_at)
         VALUES (?, ?, ?, 'app-a', 'app-a', 0, 'active', ?, ?, ?)`
      ).bind(appA, org.orgId, acctId, now, now, now),
      env.DB.prepare(
        `INSERT INTO applications (id, organization_id, cf_account_record_id, name, script_name, is_shared_bucket, status, last_seen_at, created_at, updated_at)
         VALUES (?, ?, ?, 'app-b', 'app-b', 0, 'active', ?, ?, ?)`
      ).bind(appB, org.orgId, acctId, now, now, now),
      env.DB.prepare(
        `INSERT INTO discovered_resources (id, organization_id, cf_account_record_id, app_id, resource_type, resource_id, resource_name, match_confidence, status, last_seen_at, created_at, updated_at)
         VALUES (?, ?, ?, ?, 'worker', 'app-a', 'app-a', 'high', 'active', ?, ?, ?)`
      ).bind(workerResId, org.orgId, acctId, appA, now, now, now),
      env.DB.prepare(
        `INSERT INTO discovered_resources (id, organization_id, cf_account_record_id, app_id, resource_type, resource_id, resource_name, match_confidence, status, last_seen_at, created_at, updated_at)
         VALUES (?, ?, ?, ?, 'd1', 'db-move-1', 'move-db', 'low', 'active', ?, ?, ?)`
      ).bind(d1ResId, org.orgId, acctId, appA, now, now, now),
      env.DB.prepare(
        `INSERT INTO metric_points (organization_id, cf_account_record_id, account_id, app_id, resource_type, resource_id, metric_name, bucket_ts, metric_value)
         VALUES (?, ?, '11111111111111111111111111111111', ?, 'd1', 'db-move-1', 'read_queries', 1700000000, 99)`
      ).bind(org.orgId, acctId, appA),
      env.DB.prepare(
        `INSERT INTO d1_slow_queries (id, organization_id, cf_account_record_id, app_id, database_id, query_hash, query_text, execution_count, rows_read, rows_written, avg_duration_ms, max_duration_ms, bucket_ts, updated_at)
         VALUES (?, ?, ?, ?, 'db-move-1', 'h1', 'SELECT 1', 10, 10, 0, 5, 10, 1700000000, ?)`
      ).bind(crypto.randomUUID(), org.orgId, acctId, appA, now),
    ]);

    // Worker anchor cannot be reassigned
    const moveWorker = await call(`/applications/resources/${workerResId}/assign`, {
      token: org.token,
      method: 'PATCH',
      body: { app_id: appB },
    });
    expect(moveWorker.status).toBe(400);

    // D1 resource can be reassigned and historical rows migrate to appB
    const moveD1 = await call(`/applications/resources/${d1ResId}/assign`, {
      token: org.token,
      method: 'PATCH',
      body: { app_id: appB },
    });
    expect(moveD1.status).toBe(200);

    const mp = await env.DB.prepare(
      `SELECT app_id FROM metric_points WHERE organization_id = ? AND resource_id = 'db-move-1'`
    )
      .bind(org.orgId)
      .first<{ app_id: string }>();
    expect(mp?.app_id).toBe(appB);

    const sq = await env.DB.prepare(
      `SELECT app_id FROM d1_slow_queries WHERE organization_id = ? AND database_id = 'db-move-1'`
    )
      .bind(org.orgId)
      .first<{ app_id: string }>();
    expect(sq?.app_id).toBe(appB);
  });

  it('filters active alert events and clears resolved events without touching open alerts', async () => {
    const org = await registerOrg('Alerts Cleanup Org');
    const now = new Date().toISOString();
    const acctId = crypto.randomUUID();
    const ruleId = crypto.randomUUID();
    const firingId = crypto.randomUUID();
    const ackId = crypto.randomUUID();
    const resolvedId = crypto.randomUUID();
    const enc = await encryptSecret('tok', env.TOKEN_ENCRYPTION_KEY);

    await env.DB.batch([
      env.DB.prepare(
        `INSERT INTO cloudflare_accounts (id, organization_id, name, cf_account_id, encrypted_token, token_iv, token_status, permissions_json, is_enabled, created_at, updated_at)
         VALUES (?, ?, 'Acct', '22222222222222222222222222222222', ?, ?, 'valid', '{}', 1, ?, ?)`
      ).bind(acctId, org.orgId, enc.ciphertext, enc.iv, now, now),
      env.DB.prepare(
        `INSERT INTO alert_rules (id, organization_id, cf_account_record_id, rule_key, name, metric_target, severity, threshold_value, window_minutes, config_json, is_enabled, created_at, updated_at)
         VALUES (?, ?, ?, 'worker_error_spike', 'Worker Errors', 'worker', 'high', 2, 5, '{}', 1, ?, ?)`
      ).bind(ruleId, org.orgId, acctId, now, now),
      env.DB.prepare(
        `INSERT INTO alert_events (id, organization_id, cf_account_record_id, rule_id, rule_key, resource_type, resource_id, severity, status, summary, metric_value, threshold_value, triggered_at)
         VALUES (?, ?, ?, ?, 'worker_error_spike', 'worker', 'w1', 'high', 'firing', 'Firing alert', 5, 2, ?)`
      ).bind(firingId, org.orgId, acctId, ruleId, now),
      env.DB.prepare(
        `INSERT INTO alert_events (id, organization_id, cf_account_record_id, rule_id, rule_key, resource_type, resource_id, severity, status, summary, metric_value, threshold_value, triggered_at)
         VALUES (?, ?, ?, ?, 'worker_error_spike', 'worker', 'w2', 'high', 'acknowledged', 'Ack alert', 4, 2, ?)`
      ).bind(ackId, org.orgId, acctId, ruleId, now),
      env.DB.prepare(
        `INSERT INTO alert_events (id, organization_id, cf_account_record_id, rule_id, rule_key, resource_type, resource_id, severity, status, summary, metric_value, threshold_value, triggered_at, resolved_at)
         VALUES (?, ?, ?, ?, 'worker_error_spike', 'worker', 'w3', 'high', 'resolved', 'Resolved alert', 0, 2, ?, ?)`
      ).bind(resolvedId, org.orgId, acctId, ruleId, now, now),
    ]);

    const activeRes = await call<Array<{ id: string }>>('/alerts/events?status=active', { token: org.token });
    expect(activeRes.status).toBe(200);
    expect(activeRes.body.map((e) => e.id).sort()).toEqual([ackId, firingId].sort());

    const clearRes = await call<{ deleted: number }>('/alerts/events', {
      token: org.token,
      method: 'DELETE',
    });
    expect(clearRes.status).toBe(200);
    expect(clearRes.body.deleted).toBe(1);

    const remaining = await call<Array<{ id: string }>>('/alerts/events', { token: org.token });
    expect(remaining.body.map((e) => e.id).sort()).toEqual([ackId, firingId].sort());
  });
});
