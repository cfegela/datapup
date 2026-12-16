/**
 * Auto-discovered Applications, Dynamic Dashboards, and Topology Resources
 * (/api/v1/applications & /api/v1/resources).
 */
import { Hono } from 'hono';
import { mapApplication, mapResource } from '../db/mappers';
import {
  authenticate,
  organizationIdOf,
  requireOrganization,
  requireRole,
} from '../middleware/auth';
import { rateLimit } from '../middleware/rateLimit';
import { generateDashboardAiSummary, generateLogsAiSummary } from '../services/aiSummary';
import { buildApplicationDashboard, parseTimeframe } from '../services/dashboards';
import {
  fetchApplicationLiveLogs,
  parseLogLevel,
  parseLogTimeframe,
} from '../services/logs';
import type { AppContext } from '../types';
import { isValidUUID, nowIso } from '../utils/validation';

export const applicationRoutes = new Hono<AppContext>();
applicationRoutes.use('*', authenticate, requireOrganization);

const liveLogsLimit = rateLimit({ limit: 60, windowMs: 5 * 60 * 1000 });
const aiSummaryLimit = rateLimit({ limit: 30, windowMs: 5 * 60 * 1000 });

applicationRoutes.get('/', async (c) => {
  const orgId = organizationIdOf(c.get('user'));
  const accountId = c.req.query('account_id');
  const includeArchived = c.req.query('include_archived') === 'true';

  const where: string[] = ['ap.organization_id = ?'];
  const binds: unknown[] = [orgId];

  if (accountId) {
    if (!isValidUUID(accountId)) return c.json({ error: 'invalid account_id' }, 400);
    where.push('ap.cf_account_record_id = ?');
    binds.push(accountId);
  }
  if (!includeArchived) {
    where.push(`ap.status = 'active'`);
  }

  const { results: appRows } = await c.env.DB.prepare(
    `SELECT ap.*, a.name AS account_name, a.cf_account_id,
            (SELECT COUNT(*) FROM alert_events ae WHERE ae.app_id = ap.id AND ae.status IN ('firing', 'acknowledged')) AS firing_alerts
     FROM applications ap
     JOIN cloudflare_accounts a ON a.id = ap.cf_account_record_id
     WHERE ${where.join(' AND ')}
     ORDER BY ap.is_shared_bucket ASC, ap.name ASC`
  )
    .bind(...binds)
    .all<Record<string, unknown>>();

  const { results: resCounts } = await c.env.DB.prepare(
    `SELECT app_id, resource_type, COUNT(*) AS cnt
     FROM discovered_resources
     WHERE organization_id = ? AND status = 'active' AND app_id IS NOT NULL
     GROUP BY app_id, resource_type`
  )
    .bind(orgId)
    .all<{ app_id: string; resource_type: string; cnt: number }>();

  const countsByApp = new Map<string, Record<string, number>>();
  for (const row of resCounts) {
    let map = countsByApp.get(row.app_id);
    if (!map) {
      map = {};
      countsByApp.set(row.app_id, map);
    }
    map[row.resource_type] = Number(row.cnt);
  }

  const apps = appRows.map((r) => {
    const app = mapApplication(r);
    app.resource_counts = countsByApp.get(app.id) || {};
    return app;
  });

  return c.json(apps, 200);
});

applicationRoutes.get('/:id', async (c) => {
  const id = c.req.param('id');
  if (!isValidUUID(id)) return c.json({ error: 'invalid application ID' }, 400);
  const orgId = organizationIdOf(c.get('user'));

  const row = await c.env.DB.prepare(
    `SELECT ap.*, a.name AS account_name, a.cf_account_id,
            (SELECT COUNT(*) FROM alert_events ae WHERE ae.app_id = ap.id AND ae.status IN ('firing', 'acknowledged')) AS firing_alerts
     FROM applications ap
     JOIN cloudflare_accounts a ON a.id = ap.cf_account_record_id
     WHERE ap.id = ? AND ap.organization_id = ?`
  )
    .bind(id, orgId)
    .first<Record<string, unknown>>();

  if (!row) return c.json({ error: 'application not found' }, 404);

  const { results: resRows } = await c.env.DB.prepare(
    `SELECT * FROM discovered_resources WHERE organization_id = ? AND app_id = ? ORDER BY resource_type, resource_name`
  )
    .bind(orgId, id)
    .all<Record<string, unknown>>();

  return c.json(
    {
      ...mapApplication(row),
      resources: resRows.map(mapResource),
    },
    200
  );
});

applicationRoutes.get('/:id/dashboard', async (c) => {
  const id = c.req.param('id');
  if (!isValidUUID(id)) return c.json({ error: 'invalid application ID' }, 400);
  const orgId = organizationIdOf(c.get('user'));
  const timeframe = parseTimeframe(c.req.query('timeframe'));

  const dashboard = await buildApplicationDashboard(c.env.DB, orgId, id, timeframe);
  if (!dashboard) return c.json({ error: 'application not found' }, 404);
  return c.json(dashboard, 200);
});

applicationRoutes.get('/:id/ai-summary', aiSummaryLimit, async (c) => {
  const id = c.req.param('id');
  if (!isValidUUID(id)) return c.json({ error: 'invalid application ID' }, 400);
  const orgId = organizationIdOf(c.get('user'));
  const timeframe = parseTimeframe(c.req.query('timeframe'));
  const force = c.req.query('refresh') === 'true';

  const summary = await generateDashboardAiSummary(c.env.DB, c.env, orgId, id, timeframe, { force });
  if (!summary) return c.json({ error: 'application not found' }, 404);
  return c.json(summary, 200);
});

applicationRoutes.get('/:id/logs', liveLogsLimit, async (c) => {
  const id = c.req.param('id');
  if (!isValidUUID(id)) return c.json({ error: 'invalid application ID' }, 400);
  const orgId = organizationIdOf(c.get('user'));
  const timeframe = parseLogTimeframe(c.req.query('timeframe'));
  const level = parseLogLevel(c.req.query('level'));
  const search = (c.req.query('search') || '').trim().slice(0, 200);
  const rawLimit = Number(c.req.query('limit') ?? 100);
  const limit = Number.isFinite(rawLimit) ? Math.min(Math.max(10, Math.round(rawLimit)), 200) : 100;

  const result = await fetchApplicationLiveLogs(c.env.DB, c.env, orgId, id, {
    timeframe,
    level,
    search: search || undefined,
    limit,
  });
  if (!result) return c.json({ error: 'application not found' }, 404);
  return c.json(result, 200);
});

applicationRoutes.get('/:id/logs/ai-summary', aiSummaryLimit, async (c) => {
  const id = c.req.param('id');
  if (!isValidUUID(id)) return c.json({ error: 'invalid application ID' }, 400);
  const orgId = organizationIdOf(c.get('user'));
  const timeframe = parseLogTimeframe(c.req.query('timeframe'));
  const level = parseLogLevel(c.req.query('level'));
  const search = (c.req.query('search') || '').trim().slice(0, 200);
  const rawLimit = Number(c.req.query('limit') ?? 100);
  const limit = Number.isFinite(rawLimit) ? Math.min(Math.max(10, Math.round(rawLimit)), 200) : 100;

  const summary = await generateLogsAiSummary(c.env.DB, c.env, orgId, id, {
    timeframe,
    level,
    search: search || undefined,
    limit,
  });
  if (!summary) return c.json({ error: 'application not found' }, 404);
  return c.json(summary, 200);
});

applicationRoutes.get('/:id/resources', async (c) => {
  const id = c.req.param('id');
  if (!isValidUUID(id)) return c.json({ error: 'invalid application ID' }, 400);
  const orgId = organizationIdOf(c.get('user'));

  const exists = await c.env.DB.prepare(
    `SELECT 1 AS ok FROM applications WHERE id = ? AND organization_id = ?`
  )
    .bind(id, orgId)
    .first();
  if (!exists) return c.json({ error: 'application not found' }, 404);

  const { results } = await c.env.DB.prepare(
    `SELECT * FROM discovered_resources WHERE organization_id = ? AND app_id = ? ORDER BY resource_type, resource_name`
  )
    .bind(orgId, id)
    .all<Record<string, unknown>>();
  return c.json(results.map(mapResource), 200);
});

/**
 * Manual topology reassignment (org_admin): moves a discovered resource (D1, R2,
 * DO, Zone) to a different application within the same Cloudflare account.
 */
applicationRoutes.patch('/resources/:resourceId/assign', requireRole('org_admin'), async (c) => {
  const resourceId = c.req.param('resourceId');
  if (!isValidUUID(resourceId)) return c.json({ error: 'invalid resource ID' }, 400);
  const orgId = organizationIdOf(c.get('user'));

  let body: { app_id?: string };
  try {
    body = await c.req.json();
  } catch {
    return c.json({ error: 'invalid request body' }, 400);
  }
  if (!isValidUUID(body.app_id)) {
    return c.json({ error: 'valid app_id is required' }, 400);
  }

  const resource = await c.env.DB.prepare(
    `SELECT id, cf_account_record_id, resource_type, resource_id FROM discovered_resources WHERE id = ? AND organization_id = ?`
  )
    .bind(resourceId, orgId)
    .first<{ id: string; cf_account_record_id: string; resource_type: string; resource_id: string }>();
  if (!resource) return c.json({ error: 'resource not found' }, 404);
  if (resource.resource_type === 'worker') {
    return c.json({ error: 'worker primary anchor cannot be reassigned' }, 400);
  }

  const targetApp = await c.env.DB.prepare(
    `SELECT id, cf_account_record_id FROM applications WHERE id = ? AND organization_id = ?`
  )
    .bind(body.app_id, orgId)
    .first<{ id: string; cf_account_record_id: string }>();
  if (!targetApp) return c.json({ error: 'target application not found' }, 404);
  if (targetApp.cf_account_record_id !== resource.cf_account_record_id) {
    return c.json({ error: 'resource can only be assigned to an application in the same Cloudflare account' }, 400);
  }

  const batchStmts: D1PreparedStatement[] = [
    c.env.DB.prepare(
      `UPDATE discovered_resources SET app_id = ?, match_confidence = 'manual', updated_at = ? WHERE id = ?`
    ).bind(targetApp.id, nowIso(), resource.id),
    c.env.DB.prepare(
      `UPDATE metric_points SET app_id = ?
       WHERE organization_id = ? AND cf_account_record_id = ? AND resource_type = ? AND resource_id = ?`
    ).bind(targetApp.id, orgId, resource.cf_account_record_id, resource.resource_type, resource.resource_id),
  ];
  if (resource.resource_type === 'd1') {
    batchStmts.push(
      c.env.DB.prepare(
        `UPDATE d1_slow_queries SET app_id = ?
         WHERE organization_id = ? AND cf_account_record_id = ? AND database_id = ?`
      ).bind(targetApp.id, orgId, resource.cf_account_record_id, resource.resource_id)
    );
  }
  await c.env.DB.batch(batchStmts);

  const updated = await c.env.DB.prepare(`SELECT * FROM discovered_resources WHERE id = ?`)
    .bind(resource.id)
    .first<Record<string, unknown>>();
  return c.json(mapResource(updated!), 200);
});
