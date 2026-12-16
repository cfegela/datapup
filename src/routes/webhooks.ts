/**
 * Outbound Alert Webhooks (/api/v1/webhooks).
 * - Organization members can view configured webhooks (secrets are never returned).
 * - Only org_admin can create, update, delete, and send test payloads.
 */
import { Hono } from 'hono';
import { encryptSecret } from '../crypto/tokenCrypto';
import { mapWebhook } from '../db/mappers';
import {
  authenticate,
  organizationIdOf,
  requireOrganization,
  requireRole,
} from '../middleware/auth';
import { rateLimit } from '../middleware/rateLimit';
import { dispatchWebhook } from '../services/alerts';
import type { AlertSeverity, AppContext, WebhookFormat } from '../types';
import { isValidUUID, nowIso, sanitizeString, validateWebhookUrl } from '../utils/validation';

const VALID_FORMATS: readonly WebhookFormat[] = ['generic', 'slack', 'discord'];
const VALID_SEVERITIES: readonly AlertSeverity[] = ['low', 'medium', 'high', 'critical'];

export const webhookRoutes = new Hono<AppContext>();
webhookRoutes.use('*', authenticate, requireOrganization);

webhookRoutes.get('/', async (c) => {
  const orgId = organizationIdOf(c.get('user'));
  const { results } = await c.env.DB.prepare(
    `SELECT * FROM webhooks WHERE organization_id = ? ORDER BY name ASC`
  )
    .bind(orgId)
    .all<Record<string, unknown>>();
  return c.json(results.map(mapWebhook), 200);
});

webhookRoutes.post('/', requireRole('org_admin'), async (c) => {
  let body: {
    name?: string;
    url?: string;
    format?: string;
    secret?: string;
    min_severity?: string;
    is_enabled?: boolean;
  };
  try {
    body = await c.req.json();
  } catch {
    return c.json({ error: 'invalid request body' }, 400);
  }

  const name = sanitizeString(body.name);
  const url = sanitizeString(body.url);
  if (!name) return c.json({ error: 'name is required' }, 400);
  const urlErr = validateWebhookUrl(url);
  if (urlErr) return c.json({ error: urlErr }, 400);

  const format = (body.format || 'generic') as WebhookFormat;
  if (!VALID_FORMATS.includes(format)) {
    return c.json({ error: 'format must be generic, slack, or discord' }, 400);
  }
  const minSeverity = (body.min_severity || 'medium') as AlertSeverity;
  if (!VALID_SEVERITIES.includes(minSeverity)) {
    return c.json({ error: 'invalid min_severity' }, 400);
  }

  let secretEncrypted: string | null = null;
  let secretIv: string | null = null;
  if (typeof body.secret === 'string' && body.secret.trim()) {
    const enc = await encryptSecret(body.secret.trim(), c.env.TOKEN_ENCRYPTION_KEY);
    secretEncrypted = enc.ciphertext;
    secretIv = enc.iv;
  }

  const id = crypto.randomUUID();
  const orgId = organizationIdOf(c.get('user'));
  const now = nowIso();
  const isEnabled = body.is_enabled === undefined ? true : Boolean(body.is_enabled);

  await c.env.DB.prepare(
    `INSERT INTO webhooks (
       id, organization_id, name, url, format, secret_encrypted, secret_iv,
       min_severity, is_enabled, created_at, updated_at
     ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  )
    .bind(
      id,
      orgId,
      name,
      url,
      format,
      secretEncrypted,
      secretIv,
      minSeverity,
      isEnabled ? 1 : 0,
      now,
      now
    )
    .run();

  const row = await c.env.DB.prepare(`SELECT * FROM webhooks WHERE id = ?`)
    .bind(id)
    .first<Record<string, unknown>>();
  return c.json(mapWebhook(row!), 201);
});

webhookRoutes.put('/:id', requireRole('org_admin'), async (c) => {
  const id = c.req.param('id');
  if (!isValidUUID(id)) return c.json({ error: 'invalid webhook ID' }, 400);
  const orgId = organizationIdOf(c.get('user'));

  const existing = await c.env.DB.prepare(
    `SELECT * FROM webhooks WHERE id = ? AND organization_id = ?`
  )
    .bind(id, orgId)
    .first<Record<string, unknown>>();
  if (!existing) return c.json({ error: 'webhook not found' }, 404);

  let body: {
    name?: string;
    url?: string;
    format?: string;
    secret?: string | null;
    min_severity?: string;
    is_enabled?: boolean;
  };
  try {
    body = await c.req.json();
  } catch {
    return c.json({ error: 'invalid request body' }, 400);
  }

  const name = sanitizeString(body.name) || String(existing.name);
  let url = String(existing.url);
  if (body.url !== undefined) {
    const urlErr = validateWebhookUrl(body.url);
    if (urlErr) return c.json({ error: urlErr }, 400);
    url = body.url.trim();
  }

  let format = String(existing.format) as WebhookFormat;
  if (body.format !== undefined) {
    if (!VALID_FORMATS.includes(body.format as WebhookFormat)) {
      return c.json({ error: 'format must be generic, slack, or discord' }, 400);
    }
    format = body.format as WebhookFormat;
  }

  let minSeverity = String(existing.min_severity) as AlertSeverity;
  if (body.min_severity !== undefined) {
    if (!VALID_SEVERITIES.includes(body.min_severity as AlertSeverity)) {
      return c.json({ error: 'invalid min_severity' }, 400);
    }
    minSeverity = body.min_severity as AlertSeverity;
  }

  const isEnabled =
    body.is_enabled !== undefined ? Boolean(body.is_enabled) : Boolean(existing.is_enabled);

  let secretEncrypted = existing.secret_encrypted ? String(existing.secret_encrypted) : null;
  let secretIv = existing.secret_iv ? String(existing.secret_iv) : null;
  if (body.secret === null || body.secret === '') {
    secretEncrypted = null;
    secretIv = null;
  } else if (typeof body.secret === 'string' && body.secret.trim()) {
    const enc = await encryptSecret(body.secret.trim(), c.env.TOKEN_ENCRYPTION_KEY);
    secretEncrypted = enc.ciphertext;
    secretIv = enc.iv;
  }

  await c.env.DB.prepare(
    `UPDATE webhooks
     SET name = ?, url = ?, format = ?, secret_encrypted = ?, secret_iv = ?,
         min_severity = ?, is_enabled = ?, updated_at = ?
     WHERE id = ? AND organization_id = ?`
  )
    .bind(
      name,
      url,
      format,
      secretEncrypted,
      secretIv,
      minSeverity,
      isEnabled ? 1 : 0,
      nowIso(),
      id,
      orgId
    )
    .run();

  const updated = await c.env.DB.prepare(`SELECT * FROM webhooks WHERE id = ?`)
    .bind(id)
    .first<Record<string, unknown>>();
  return c.json(mapWebhook(updated!), 200);
});

webhookRoutes.delete('/:id', requireRole('org_admin'), async (c) => {
  const id = c.req.param('id');
  if (!isValidUUID(id)) return c.json({ error: 'invalid webhook ID' }, 400);
  const orgId = organizationIdOf(c.get('user'));

  const res = await c.env.DB.prepare(
    `DELETE FROM webhooks WHERE id = ? AND organization_id = ?`
  )
    .bind(id, orgId)
    .run();

  if ((res.meta.changes ?? 0) === 0) {
    return c.json({ error: 'webhook not found' }, 404);
  }
  return c.body(null, 204);
});

const webhookTestLimit = rateLimit({ limit: 15, windowMs: 5 * 60 * 1000 });

webhookRoutes.post('/:id/test', requireRole('org_admin'), webhookTestLimit, async (c) => {
  const id = c.req.param('id');
  if (!isValidUUID(id)) return c.json({ error: 'invalid webhook ID' }, 400);
  const orgId = organizationIdOf(c.get('user'));

  const row = await c.env.DB.prepare(
    `SELECT * FROM webhooks WHERE id = ? AND organization_id = ?`
  )
    .bind(id, orgId)
    .first<Record<string, unknown>>();
  if (!row) return c.json({ error: 'webhook not found' }, 404);

  const delivery = await dispatchWebhook(c.env.DB, c.env, row, {
    event_type: 'webhook.test',
    severity: 'low',
    rule_name: 'Datapup Test Notification',
    summary: `Test notification from Datapup for webhook "${row.name}"`,
    triggered_at: nowIso(),
  });

  return c.json(delivery, delivery.ok ? 200 : 502);
});
