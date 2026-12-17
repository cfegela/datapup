/**
 * Alert Rules & Alert Events (/api/v1/alerts).
 * - All organization members can view alert rules and alert events.
 * - Only org_admin can modify rules, acknowledge/resolve events, or trigger evaluation.
 */
import { Hono } from 'hono';
import { mapAlertEvent, mapAlertRule } from '../db/mappers';
import {
  authenticate,
  organizationIdOf,
  requireOrganization,
  requireRole,
} from '../middleware/auth';
import { rateLimit } from '../middleware/rateLimit';
import { evaluateAccountAlerts } from '../services/alerts';
import type { AlertSeverity, AppContext } from '../types';
import { isValidUUID, nowIso, parseFiniteNumber, sanitizeString } from '../utils/validation';

const VALID_SEVERITIES: readonly AlertSeverity[] = ['critical', 'high', 'medium', 'low'];

const ALLOWED_RULE_CONFIG_KEYS = new Set([
  'min_requests',
  'min_queries',
  'tier_limit_bytes',
  'min_increase_pct',
]);

function validateRuleConfig(raw: unknown): { ok: true; json: string } | { ok: false; error: string } {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    return { ok: false, error: 'config must be a JSON object' };
  }
  const clean: Record<string, number> = {};
  for (const [k, v] of Object.entries(raw as Record<string, unknown>)) {
    if (!ALLOWED_RULE_CONFIG_KEYS.has(k)) {
      return { ok: false, error: `unsupported config key: ${k}` };
    }
    const n = parseFiniteNumber(v);
    if (n === null || n < 0) {
      return { ok: false, error: `config.${k} must be a non-negative number` };
    }
    clean[k] = n;
  }
  return { ok: true, json: JSON.stringify(clean) };
}

const evaluateLimit = rateLimit({ limit: 30, windowMs: 5 * 60 * 1000 });

export const alertRoutes = new Hono<AppContext>();
alertRoutes.use('*', authenticate, requireOrganization);

alertRoutes.get('/rules', async (c) => {
  const orgId = organizationIdOf(c.get('user'));
  const accountId = c.req.query('account_id');

  const where = ['organization_id = ?'];
  const binds: unknown[] = [orgId];
  if (accountId) {
    if (!isValidUUID(accountId)) return c.json({ error: 'invalid account_id' }, 400);
    where.push('(cf_account_record_id = ? OR cf_account_record_id IS NULL)');
    binds.push(accountId);
  }

  const { results } = await c.env.DB.prepare(
    `SELECT * FROM alert_rules WHERE ${where.join(' AND ')} ORDER BY severity ASC, name ASC`
  )
    .bind(...binds)
    .all<Record<string, unknown>>();
  return c.json(results.map(mapAlertRule), 200);
});

alertRoutes.put('/rules/:id', requireRole('org_admin'), async (c) => {
  const id = c.req.param('id');
  if (!isValidUUID(id)) return c.json({ error: 'invalid rule ID' }, 400);
  const orgId = organizationIdOf(c.get('user'));

  const existing = await c.env.DB.prepare(
    `SELECT * FROM alert_rules WHERE id = ? AND organization_id = ?`
  )
    .bind(id, orgId)
    .first<Record<string, unknown>>();
  if (!existing) return c.json({ error: 'alert rule not found' }, 404);

  let body: {
    name?: string;
    description?: string;
    threshold_value?: number;
    window_minutes?: number;
    severity?: string;
    is_enabled?: boolean;
    config?: Record<string, unknown>;
  };
  try {
    body = await c.req.json();
  } catch {
    return c.json({ error: 'invalid request body' }, 400);
  }

  const name = sanitizeString(body.name) || String(existing.name);
  const description =
    body.description !== undefined ? sanitizeString(body.description) : String(existing.description || '');

  let thresholdValue = Number(existing.threshold_value);
  if (body.threshold_value !== undefined) {
    const parsed = parseFiniteNumber(body.threshold_value);
    if (parsed === null || parsed < 0) {
      return c.json({ error: 'threshold_value must be a non-negative number' }, 400);
    }
    thresholdValue = parsed;
  }

  let windowMinutes = Number(existing.window_minutes);
  if (body.window_minutes !== undefined) {
    const parsed = parseFiniteNumber(body.window_minutes);
    if (parsed === null || !Number.isInteger(parsed) || parsed < 1 || parsed > 1440) {
      return c.json({ error: 'window_minutes must be an integer between 1 and 1440' }, 400);
    }
    windowMinutes = parsed;
  }

  let severity = String(existing.severity) as AlertSeverity;
  if (body.severity !== undefined) {
    if (!VALID_SEVERITIES.includes(body.severity as AlertSeverity)) {
      return c.json({ error: 'invalid severity' }, 400);
    }
    severity = body.severity as AlertSeverity;
  }

  const isEnabled =
    body.is_enabled !== undefined ? Boolean(body.is_enabled) : Boolean(existing.is_enabled);
  let configJson = String(existing.config_json || '{}');
  if (body.config !== undefined) {
    const cfgCheck = validateRuleConfig(body.config);
    if (!cfgCheck.ok) return c.json({ error: cfgCheck.error }, 400);
    configJson = cfgCheck.json;
  }

  await c.env.DB.prepare(
    `UPDATE alert_rules
     SET name = ?, description = ?, threshold_value = ?, window_minutes = ?,
         severity = ?, is_enabled = ?, config_json = ?, updated_at = ?
     WHERE id = ? AND organization_id = ?`
  )
    .bind(
      name,
      description,
      thresholdValue,
      windowMinutes,
      severity,
      isEnabled ? 1 : 0,
      configJson,
      nowIso(),
      id,
      orgId
    )
    .run();

  const updated = await c.env.DB.prepare(`SELECT * FROM alert_rules WHERE id = ?`)
    .bind(id)
    .first<Record<string, unknown>>();
  return c.json(mapAlertRule(updated!), 200);
});

alertRoutes.get('/events', async (c) => {
  const orgId = organizationIdOf(c.get('user'));
  const status = c.req.query('status');
  const severity = c.req.query('severity');
  const appId = c.req.query('app_id');
  const accountId = c.req.query('account_id');

  const where = ['ae.organization_id = ?'];
  const binds: unknown[] = [orgId];

  if (status === 'active') {
    where.push(`ae.status IN ('firing', 'acknowledged')`);
  } else if (status && ['firing', 'acknowledged', 'resolved'].includes(status)) {
    where.push('ae.status = ?');
    binds.push(status);
  }
  if (severity && VALID_SEVERITIES.includes(severity as AlertSeverity)) {
    where.push('ae.severity = ?');
    binds.push(severity);
  }
  if (appId) {
    if (!isValidUUID(appId)) return c.json({ error: 'invalid app_id' }, 400);
    where.push('ae.app_id = ?');
    binds.push(appId);
  }
  if (accountId) {
    if (!isValidUUID(accountId)) return c.json({ error: 'invalid account_id' }, 400);
    where.push('ae.cf_account_record_id = ?');
    binds.push(accountId);
  }

  const { results } = await c.env.DB.prepare(
    `SELECT ae.*, ap.name AS app_name, a.name AS account_name, ar.name AS rule_name
     FROM alert_events ae
     LEFT JOIN applications ap ON ap.id = ae.app_id
     LEFT JOIN cloudflare_accounts a ON a.id = ae.cf_account_record_id
     LEFT JOIN alert_rules ar ON ar.id = ae.rule_id
     WHERE ${where.join(' AND ')}
     ORDER BY CASE ae.status WHEN 'firing' THEN 0 WHEN 'acknowledged' THEN 1 ELSE 2 END,
              ae.triggered_at DESC
     LIMIT 200`
  )
    .bind(...binds)
    .all<Record<string, unknown>>();

  return c.json(results.map(mapAlertEvent), 200);
});

alertRoutes.delete('/events', requireRole('org_admin'), async (c) => {
  const orgId = organizationIdOf(c.get('user'));
  const res = await c.env.DB.prepare(
    `DELETE FROM alert_events WHERE organization_id = ? AND status = 'resolved'`
  )
    .bind(orgId)
    .run();
  return c.json({ deleted: res.meta.changes ?? 0 }, 200);
});

alertRoutes.post('/events/:id/acknowledge', requireRole('org_admin'), async (c) => {
  const id = c.req.param('id');
  if (!isValidUUID(id)) return c.json({ error: 'invalid alert event ID' }, 400);
  const orgId = organizationIdOf(c.get('user'));
  const userId = c.get('user')!.userId;

  const res = await c.env.DB.prepare(
    `UPDATE alert_events
     SET status = 'acknowledged', acknowledged_at = ?, acknowledged_by = ?
     WHERE id = ? AND organization_id = ? AND status = 'firing'`
  )
    .bind(nowIso(), userId, id, orgId)
    .run();

  if ((res.meta.changes ?? 0) === 0) {
    return c.json({ error: 'firing alert event not found' }, 404);
  }

  const row = await c.env.DB.prepare(`SELECT * FROM alert_events WHERE id = ?`)
    .bind(id)
    .first<Record<string, unknown>>();
  return c.json(mapAlertEvent(row!), 200);
});

alertRoutes.post('/events/:id/resolve', requireRole('org_admin'), async (c) => {
  const id = c.req.param('id');
  if (!isValidUUID(id)) return c.json({ error: 'invalid alert event ID' }, 400);
  const orgId = organizationIdOf(c.get('user'));

  const res = await c.env.DB.prepare(
    `UPDATE alert_events
     SET status = 'resolved', resolved_at = ?
     WHERE id = ? AND organization_id = ? AND status IN ('firing', 'acknowledged')`
  )
    .bind(nowIso(), id, orgId)
    .run();

  if ((res.meta.changes ?? 0) === 0) {
    return c.json({ error: 'open alert event not found' }, 404);
  }

  const row = await c.env.DB.prepare(`SELECT * FROM alert_events WHERE id = ?`)
    .bind(id)
    .first<Record<string, unknown>>();
  return c.json(mapAlertEvent(row!), 200);
});

alertRoutes.post('/evaluate', requireRole('org_admin'), evaluateLimit, async (c) => {
  const orgId = organizationIdOf(c.get('user'));
  const { results } = await c.env.DB.prepare(
    `SELECT id FROM cloudflare_accounts WHERE organization_id = ? AND is_enabled = 1`
  )
    .bind(orgId)
    .all<{ id: string }>();

  let rulesEvaluated = 0;
  let alertsOpened = 0;
  let alertsResolved = 0;
  let webhooksSent = 0;

  for (const acct of results) {
    const r = await evaluateAccountAlerts(c.env.DB, c.env, orgId, acct.id);
    rulesEvaluated += r.rules_evaluated;
    alertsOpened += r.alerts_opened;
    alertsResolved += r.alerts_resolved;
    webhooksSent += r.webhooks_sent;
  }

  return c.json(
    {
      rules_evaluated: rulesEvaluated,
      alerts_opened: alertsOpened,
      alerts_resolved: alertsResolved,
      webhooks_sent: webhooksSent,
    },
    200
  );
});
