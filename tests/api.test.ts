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
     VALUES ('00000000-0000-4000-8000-000000000001', ?, ?, 'system_admin', 'System', 'Administrator', 1, 1)`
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

    // Member logs in and can read org endpoints, but cannot mutate org users or webhooks
    const memberLogin = await loginAs(memberEmail, memberPass);
    expect(memberLogin.res.status).toBe(200);
    const memberToken = memberLogin.body.access_token!;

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
});
