/**
 * Cloudflare Accounts management & onboarding (/api/v1/accounts).
 * - Organization members (user + org_admin) can list and view linked accounts.
 * - Only org_admin can link, update, delete, re-verify, trigger discovery, or poll.
 * - API tokens are verified via Cloudflare REST + GraphQL probe, encrypted with
 *   AES-256-GCM before storage, and NEVER returned in API responses.
 */
import { Hono } from 'hono';
import { CloudflareClient } from '../cloudflare/client';
import { encryptSecret } from '../crypto/tokenCrypto';
import { mapCloudflareAccount, mapCloudflareAccountWithSecret } from '../db/mappers';
import {
  authenticate,
  organizationIdOf,
  requireOrganization,
  requireRole,
} from '../middleware/auth';
import { rateLimit } from '../middleware/rateLimit';
import { evaluateAccountAlerts } from '../services/alerts';
import { ensureDefaultAlertRules, runAccountDiscovery } from '../services/discovery';
import { runFastPoll, runSlowPoll } from '../services/poller';
import type { AppContext } from '../types';
import { getClientIp, logSecurityEvent } from '../utils/logger';
import { isValidCfAccountId, isValidUUID, nowIso, sanitizeString } from '../utils/validation';

export const accountRoutes = new Hono<AppContext>();
accountRoutes.use('*', authenticate, requireOrganization);

const ACCOUNT_LIST_SQL = `
  SELECT a.id, a.organization_id, a.name, a.cf_account_id, a.token_status,
         a.permissions_json, a.last_verified_at, a.last_discovered_at,
         a.last_fast_poll_at, a.last_slow_poll_at, a.last_error, a.is_enabled,
         a.created_at, a.updated_at,
         (SELECT COUNT(*) FROM applications ap WHERE ap.cf_account_record_id = a.id AND ap.status = 'active') AS app_count,
         (SELECT COUNT(*) FROM discovered_resources dr WHERE dr.cf_account_record_id = a.id AND dr.status = 'active') AS resource_count
  FROM cloudflare_accounts a`;

accountRoutes.get('/', async (c) => {
  const orgId = organizationIdOf(c.get('user'));
  const { results } = await c.env.DB.prepare(
    `${ACCOUNT_LIST_SQL} WHERE a.organization_id = ? ORDER BY a.name ASC`
  )
    .bind(orgId)
    .all<Record<string, unknown>>();
  return c.json(results.map(mapCloudflareAccount), 200);
});

accountRoutes.get('/:id', async (c) => {
  const id = c.req.param('id');
  if (!isValidUUID(id)) return c.json({ error: 'invalid account ID' }, 400);
  const orgId = organizationIdOf(c.get('user'));

  const row = await c.env.DB.prepare(
    `${ACCOUNT_LIST_SQL} WHERE a.id = ? AND a.organization_id = ?`
  )
    .bind(id, orgId)
    .first<Record<string, unknown>>();
  if (!row) return c.json({ error: 'Cloudflare account not found' }, 404);
  return c.json(mapCloudflareAccount(row), 200);
});

/**
 * Onboarding flow:
 * 1. Validate Account ID + API Token
 * 2. Immediate verification: GET /user/tokens/verify
 * 3. Connectivity probe: GraphQL Account Analytics query
 * 4. Encrypt token with AES-256-GCM and persist
 * 5. Seed default alert rules & run initial Auto-Discovery
 */
accountRoutes.post('/', requireRole('org_admin'), async (c) => {
  let body: {
    name?: string;
    cf_account_id?: string;
    api_token?: string;
    skip_initial_discovery?: boolean;
  };
  try {
    body = await c.req.json();
  } catch {
    return c.json({ error: 'invalid request body' }, 400);
  }

  const name = sanitizeString(body.name);
  const cfAccountId = sanitizeString(body.cf_account_id).toLowerCase();
  const apiToken = typeof body.api_token === 'string' ? body.api_token.trim() : '';

  if (!name || !cfAccountId || !apiToken) {
    return c.json({ error: 'name, cf_account_id, and api_token are required' }, 400);
  }
  if (name.length > 100) {
    return c.json({ error: 'account name must be 100 characters or less' }, 400);
  }
  if (!isValidCfAccountId(cfAccountId)) {
    return c.json({ error: 'cf_account_id must be a 32-character hexadecimal Cloudflare Account ID' }, 400);
  }

  const orgId = organizationIdOf(c.get('user'));

  const dup = await c.env.DB.prepare(
    `SELECT 1 AS ok FROM cloudflare_accounts WHERE organization_id = ? AND cf_account_id = ?`
  )
    .bind(orgId, cfAccountId)
    .first();
  if (dup) {
    return c.json({ error: 'this Cloudflare Account ID is already linked to your organization' }, 409);
  }

  // Step 2 & 3: Verify token & GraphQL analytics probe
  const client = new CloudflareClient(apiToken);
  const verification = await client.verifyToken();
  if (!verification.valid) {
    return c.json(
      { error: `Cloudflare token verification failed: ${verification.error || verification.status}` },
      400
    );
  }

  const probe = await client.probeGraphQLAnalytics(cfAccountId);
  if (!probe.ok) {
    return c.json(
      { error: `Cloudflare GraphQL Analytics probe failed: ${probe.error || 'insufficient permissions'}` },
      400
    );
  }

  // Step 4: AES-256-GCM encrypt & persist
  const encrypted = await encryptSecret(apiToken, c.env.TOKEN_ENCRYPTION_KEY);
  const id = crypto.randomUUID();
  const now = nowIso();
  const permissions: Record<string, boolean> = { account_analytics: true };

  await c.env.DB.prepare(
    `INSERT INTO cloudflare_accounts (
       id, organization_id, name, cf_account_id, encrypted_token, token_iv,
       token_status, permissions_json, last_verified_at, is_enabled, created_at, updated_at
     ) VALUES (?, ?, ?, ?, ?, ?, 'valid', ?, ?, 1, ?, ?)`
  )
    .bind(
      id,
      orgId,
      name,
      cfAccountId,
      encrypted.ciphertext,
      encrypted.iv,
      JSON.stringify(permissions),
      now,
      now,
      now
    )
    .run();

  await ensureDefaultAlertRules(c.env.DB, orgId, id);

  let discovery = null;
  if (!body.skip_initial_discovery) {
    const storedRow = await c.env.DB.prepare(`SELECT * FROM cloudflare_accounts WHERE id = ?`)
      .bind(id)
      .first<Record<string, unknown>>();
    if (storedRow) {
      try {
        discovery = await runAccountDiscovery(
          c.env.DB,
          c.env,
          mapCloudflareAccountWithSecret(storedRow)
        );
      } catch (err) {
        // Account is linked and verified; discovery warnings shouldn't roll back onboarding
        discovery = {
          applications_active: 0,
          applications_archived: 0,
          resources_active: 0,
          resources_archived: 0,
          warnings: [err instanceof Error ? err.message : 'initial discovery failed'],
          permissions,
        };
      }
    }
  }

  const authUser = c.get('user')!;
  logSecurityEvent(
    'CF_ACCOUNT_LINKED',
    authUser.userId,
    authUser.email,
    getClientIp(c.req.raw.headers),
    `linked Cloudflare account ${name} (${cfAccountId}) to organization ${orgId}`
  );

  const createdRow = await c.env.DB.prepare(`${ACCOUNT_LIST_SQL} WHERE a.id = ?`)
    .bind(id)
    .first<Record<string, unknown>>();

  return c.json({ account: mapCloudflareAccount(createdRow!), discovery }, 201);
});

accountRoutes.put('/:id', requireRole('org_admin'), async (c) => {
  const id = c.req.param('id');
  if (!isValidUUID(id)) return c.json({ error: 'invalid account ID' }, 400);
  const orgId = organizationIdOf(c.get('user'));

  const existing = await c.env.DB.prepare(
    `SELECT * FROM cloudflare_accounts WHERE id = ? AND organization_id = ?`
  )
    .bind(id, orgId)
    .first<Record<string, unknown>>();
  if (!existing) return c.json({ error: 'Cloudflare account not found' }, 404);

  let body: { name?: string; api_token?: string; is_enabled?: boolean };
  try {
    body = await c.req.json();
  } catch {
    return c.json({ error: 'invalid request body' }, 400);
  }

  const name = sanitizeString(body.name) || String(existing.name);
  const isEnabled =
    body.is_enabled !== undefined ? Boolean(body.is_enabled) : Boolean(existing.is_enabled);
  const now = nowIso();

  let encryptedToken = String(existing.encrypted_token);
  let tokenIv = String(existing.token_iv);
  let tokenStatus = String(existing.token_status);
  let lastVerifiedAt = existing.last_verified_at ? String(existing.last_verified_at) : null;
  let lastError = existing.last_error ? String(existing.last_error) : null;

  if (typeof body.api_token === 'string' && body.api_token.trim()) {
    const newToken = body.api_token.trim();
    const client = new CloudflareClient(newToken);
    const verification = await client.verifyToken();
    if (!verification.valid) {
      return c.json(
        { error: `Cloudflare token verification failed: ${verification.error || verification.status}` },
        400
      );
    }
    const probe = await client.probeGraphQLAnalytics(String(existing.cf_account_id));
    if (!probe.ok) {
      return c.json(
        { error: `Cloudflare GraphQL Analytics probe failed: ${probe.error || 'insufficient permissions'}` },
        400
      );
    }
    const encrypted = await encryptSecret(newToken, c.env.TOKEN_ENCRYPTION_KEY);
    encryptedToken = encrypted.ciphertext;
    tokenIv = encrypted.iv;
    tokenStatus = 'valid';
    lastVerifiedAt = now;
    lastError = null;
  }

  await c.env.DB.prepare(
    `UPDATE cloudflare_accounts
     SET name = ?, encrypted_token = ?, token_iv = ?, token_status = ?,
         last_verified_at = ?, last_error = ?, is_enabled = ?, updated_at = ?
     WHERE id = ? AND organization_id = ?`
  )
    .bind(
      name,
      encryptedToken,
      tokenIv,
      tokenStatus,
      lastVerifiedAt,
      lastError,
      isEnabled ? 1 : 0,
      now,
      id,
      orgId
    )
    .run();

  const authUser = c.get('user')!;
  logSecurityEvent(
    'CF_ACCOUNT_UPDATED',
    authUser.userId,
    authUser.email,
    getClientIp(c.req.raw.headers),
    `updated Cloudflare account ${id}`
  );

  const updated = await c.env.DB.prepare(`${ACCOUNT_LIST_SQL} WHERE a.id = ?`)
    .bind(id)
    .first<Record<string, unknown>>();
  return c.json(mapCloudflareAccount(updated!), 200);
});

accountRoutes.delete('/:id', requireRole('org_admin'), async (c) => {
  const id = c.req.param('id');
  if (!isValidUUID(id)) return c.json({ error: 'invalid account ID' }, 400);
  const orgId = organizationIdOf(c.get('user'));

  const res = await c.env.DB.prepare(
    `DELETE FROM cloudflare_accounts WHERE id = ? AND organization_id = ?`
  )
    .bind(id, orgId)
    .run();

  if ((res.meta.changes ?? 0) === 0) {
    return c.json({ error: 'Cloudflare account not found' }, 404);
  }

  const authUser = c.get('user')!;
  logSecurityEvent(
    'CF_ACCOUNT_DELETED',
    authUser.userId,
    authUser.email,
    getClientIp(c.req.raw.headers),
    `deleted Cloudflare account ${id}`
  );

  return c.body(null, 204);
});

const manualOpsLimit = rateLimit({ limit: 30, windowMs: 5 * 60 * 1000 });

accountRoutes.post('/:id/verify', requireRole('org_admin'), manualOpsLimit, async (c) => {
  const id = c.req.param('id');
  if (!isValidUUID(id)) return c.json({ error: 'invalid account ID' }, 400);
  const orgId = organizationIdOf(c.get('user'));

  const row = await c.env.DB.prepare(
    `SELECT * FROM cloudflare_accounts WHERE id = ? AND organization_id = ?`
  )
    .bind(id, orgId)
    .first<Record<string, unknown>>();
  if (!row) return c.json({ error: 'Cloudflare account not found' }, 404);

  const acct = mapCloudflareAccountWithSecret(row);
  const { decryptSecret } = await import('../crypto/tokenCrypto');
  const token = await decryptSecret(acct.encrypted_token, acct.token_iv, c.env.TOKEN_ENCRYPTION_KEY);
  const client = new CloudflareClient(token);
  const verify = await client.verifyToken();
  const probe = verify.valid ? await client.probeGraphQLAnalytics(acct.cf_account_id) : { ok: false, error: verify.error };

  const now = nowIso();
  const status = verify.valid && probe.ok ? 'valid' : 'invalid';
  const errMsg = !verify.valid ? verify.error : !probe.ok ? probe.error : null;

  await c.env.DB.prepare(
    `UPDATE cloudflare_accounts SET token_status = ?, last_verified_at = ?, last_error = ?, updated_at = ? WHERE id = ?`
  )
    .bind(status, now, errMsg || null, now, id)
    .run();

  return c.json(
    {
      token_valid: verify.valid,
      graphql_ok: probe.ok,
      token_status: status,
      error: errMsg || null,
    },
    200
  );
});

accountRoutes.post('/:id/discover', requireRole('org_admin'), manualOpsLimit, async (c) => {
  const id = c.req.param('id');
  if (!isValidUUID(id)) return c.json({ error: 'invalid account ID' }, 400);
  const orgId = organizationIdOf(c.get('user'));

  const row = await c.env.DB.prepare(
    `SELECT * FROM cloudflare_accounts WHERE id = ? AND organization_id = ?`
  )
    .bind(id, orgId)
    .first<Record<string, unknown>>();
  if (!row) return c.json({ error: 'Cloudflare account not found' }, 404);

  const summary = await runAccountDiscovery(
    c.env.DB,
    c.env,
    mapCloudflareAccountWithSecret(row)
  );
  return c.json(summary, 200);
});

accountRoutes.post('/:id/poll', requireRole('org_admin'), manualOpsLimit, async (c) => {
  const id = c.req.param('id');
  if (!isValidUUID(id)) return c.json({ error: 'invalid account ID' }, 400);
  const orgId = organizationIdOf(c.get('user'));

  const row = await c.env.DB.prepare(
    `SELECT * FROM cloudflare_accounts WHERE id = ? AND organization_id = ?`
  )
    .bind(id, orgId)
    .first<Record<string, unknown>>();
  if (!row) return c.json({ error: 'Cloudflare account not found' }, 404);

  const tier = c.req.query('tier') || 'all';
  const acct = mapCloudflareAccountWithSecret(row);
  const result: Record<string, unknown> = {};

  if (tier === 'fast' || tier === 'all') {
    result.fast = await runFastPoll(c.env.DB, c.env, acct);
  }
  if (tier === 'slow' || tier === 'all') {
    result.slow = await runSlowPoll(c.env.DB, c.env, acct);
  }
  result.alerts = await evaluateAccountAlerts(c.env.DB, c.env, orgId, id);

  return c.json(result, 200);
});
