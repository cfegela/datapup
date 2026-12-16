/**
 * System administration (role: system_admin): organizations, invite codes, and
 * narrow per-organization support actions (list members, add org_admin, reset
 * password, deactivate/reactivate). Belongs to no organization and has no
 * monitoring data access.
 */
import { Hono, type Context } from 'hono';
import { generateInviteCode, hashInviteCode } from '../auth/invites';
import { generateTemporaryPassword, hashPassword } from '../auth/password';
import { mapOrganization, mapUser } from '../db/mappers';
import { authenticate, requireRole } from '../middleware/auth';
import type { AppContext } from '../types';
import { getClientIp, logSecurityEvent } from '../utils/logger';
import { isValidUUID, normalizeEmail, nowIso, sanitizeString, validateEmail } from '../utils/validation';
import { otherActiveOrgAdmins } from './organization';

export const systemRoutes = new Hono<AppContext>();
systemRoutes.use('*', authenticate, requireRole('system_admin'));

const ORG_SELECT = `
  SELECT o.id, o.name, o.description, o.created_at, o.updated_at,
         (SELECT COUNT(*) FROM users u WHERE u.organization_id = o.id AND u.deleted_at IS NULL) AS user_count,
         (SELECT COUNT(*) FROM cloudflare_accounts a WHERE a.organization_id = o.id) AS account_count,
         (SELECT COUNT(*) FROM applications ap WHERE ap.organization_id = o.id AND ap.status = 'active') AS app_count
  FROM organizations o`;

systemRoutes.get('/organizations', async (c) => {
  const { results } = await c.env.DB.prepare(`${ORG_SELECT} ORDER BY o.name ASC`).all<
    Record<string, unknown>
  >();
  return c.json(results.map(mapOrganization), 200);
});

systemRoutes.get('/organizations/:id', async (c) => {
  const id = c.req.param('id');
  if (!isValidUUID(id)) return c.json({ error: 'invalid organization ID' }, 400);
  const row = await c.env.DB.prepare(`${ORG_SELECT} WHERE o.id = ?`)
    .bind(id)
    .first<Record<string, unknown>>();
  if (!row) return c.json({ error: 'organization not found' }, 404);
  return c.json(mapOrganization(row), 200);
});

systemRoutes.post('/organizations', async (c) => {
  let body: { name?: string; description?: string };
  try {
    body = await c.req.json();
  } catch {
    return c.json({ error: 'invalid request body' }, 400);
  }

  const name = sanitizeString(body.name);
  if (!name) return c.json({ error: 'name is required' }, 400);

  const id = crypto.randomUUID();
  const now = nowIso();
  const description = sanitizeString(body.description);

  await c.env.DB.prepare(
    `INSERT INTO organizations (id, name, description, created_at, updated_at) VALUES (?, ?, ?, ?, ?)`
  )
    .bind(id, name, description, now, now)
    .run();

  return c.json(
    mapOrganization({
      id,
      name,
      description,
      created_at: now,
      updated_at: now,
      user_count: 0,
      account_count: 0,
      app_count: 0,
    }),
    201
  );
});

systemRoutes.put('/organizations/:id', async (c) => {
  const id = c.req.param('id');
  if (!isValidUUID(id)) return c.json({ error: 'invalid organization ID' }, 400);

  let body: { name?: string; description?: string };
  try {
    body = await c.req.json();
  } catch {
    return c.json({ error: 'invalid request body' }, 400);
  }

  const name = sanitizeString(body.name);
  if (!name) return c.json({ error: 'name is required' }, 400);

  const description = sanitizeString(body.description);
  const res = await c.env.DB.prepare(
    `UPDATE organizations SET name = ?, description = ?, updated_at = ? WHERE id = ?`
  )
    .bind(name, description, nowIso(), id)
    .run();

  if ((res.meta.changes ?? 0) === 0) {
    return c.json({ error: 'organization not found' }, 404);
  }

  const row = await c.env.DB.prepare(`${ORG_SELECT} WHERE o.id = ?`)
    .bind(id)
    .first<Record<string, unknown>>();
  return c.json(mapOrganization(row!), 200);
});

systemRoutes.delete('/organizations/:id', async (c) => {
  const id = c.req.param('id');
  if (!isValidUUID(id)) return c.json({ error: 'invalid organization ID' }, 400);

  const existing = await c.env.DB.prepare(`SELECT name FROM organizations WHERE id = ?`)
    .bind(id)
    .first<{ name: string }>();
  if (!existing) return c.json({ error: 'organization not found' }, 404);

  await c.env.DB.prepare(`DELETE FROM organizations WHERE id = ?`).bind(id).run();

  logSecurityEvent(
    'ORG_DELETED',
    c.get('user')!.userId,
    '',
    getClientIp(c.req.raw.headers),
    `deleted organization ${existing.name} (${id})`
  );

  return c.body(null, 204);
});

// ---------------------------------------------------------------------------
// Invite codes
// ---------------------------------------------------------------------------

const DEFAULT_INVITE_DAYS = 14;
const MAX_INVITE_DAYS = 90;

function inviteStatus(row: Record<string, unknown>, now: string): string {
  if (row.redeemed_at) return 'redeemed';
  if (row.revoked_at) return 'revoked';
  if (String(row.expires_at) <= now) return 'expired';
  return 'active';
}

function mapInvite(row: Record<string, unknown>, now: string) {
  return {
    id: String(row.id),
    note: row.note ? String(row.note) : '',
    status: inviteStatus(row, now),
    expires_at: String(row.expires_at),
    created_at: String(row.created_at),
    redeemed_at: row.redeemed_at ? String(row.redeemed_at) : null,
    revoked_at: row.revoked_at ? String(row.revoked_at) : null,
    organization_id: row.organization_id ? String(row.organization_id) : null,
    organization_name: row.organization_name ? String(row.organization_name) : null,
    redeemed_by_email: row.redeemed_by_email ? String(row.redeemed_by_email) : null,
  };
}

systemRoutes.get('/invites', async (c) => {
  const { results } = await c.env.DB.prepare(
    `SELECT i.id, i.note, i.expires_at, i.created_at, i.redeemed_at, i.revoked_at, i.organization_id,
            o.name AS organization_name, u.email AS redeemed_by_email
     FROM org_invites i
     LEFT JOIN organizations o ON o.id = i.organization_id
     LEFT JOIN users u ON u.id = i.redeemed_by_user_id
     ORDER BY i.created_at DESC`
  ).all<Record<string, unknown>>();
  const now = nowIso();
  return c.json(
    results.map((r) => mapInvite(r, now)),
    200
  );
});

systemRoutes.post('/invites', async (c) => {
  let body: { note?: string; expires_in_days?: number } = {};
  try {
    body = await c.req.json();
  } catch {
    // empty body is fine
  }

  const days =
    body.expires_in_days === undefined ? DEFAULT_INVITE_DAYS : Number(body.expires_in_days);
  if (!Number.isInteger(days) || days < 1 || days > MAX_INVITE_DAYS) {
    return c.json({ error: `expires_in_days must be between 1 and ${MAX_INVITE_DAYS}` }, 400);
  }

  const note = sanitizeString(body.note).slice(0, 200);
  const code = generateInviteCode();
  const id = crypto.randomUUID();
  const now = nowIso();
  const expiresAt = new Date(Date.now() + days * 24 * 60 * 60 * 1000).toISOString();
  const authUser = c.get('user')!;

  await c.env.DB.prepare(
    `INSERT INTO org_invites (id, code_hash, note, created_by, expires_at, created_at)
     VALUES (?, ?, ?, ?, ?, ?)`
  )
    .bind(id, await hashInviteCode(code), note, authUser.userId, expiresAt, now)
    .run();

  logSecurityEvent(
    'INVITE_CREATED',
    authUser.userId,
    '',
    getClientIp(c.req.raw.headers),
    `created organization invite ${id}`
  );

  return c.json(
    {
      ...mapInvite({ id, note, expires_at: expiresAt, created_at: now }, now),
      code,
    },
    201
  );
});

systemRoutes.delete('/invites/:id', async (c) => {
  const id = c.req.param('id');
  if (!isValidUUID(id)) return c.json({ error: 'invalid invite ID' }, 400);

  const res = await c.env.DB.prepare(
    `UPDATE org_invites SET revoked_at = ?
     WHERE id = ? AND redeemed_at IS NULL AND revoked_at IS NULL`
  )
    .bind(nowIso(), id)
    .run();

  if ((res.meta.changes ?? 0) === 0) {
    return c.json({ error: 'invite not found or already used' }, 404);
  }

  return c.body(null, 204);
});

// ---------------------------------------------------------------------------
// Per-organization support actions
// ---------------------------------------------------------------------------

const MEMBER_COLS =
  'id, email, role, first_name, last_name, is_active, must_change_password, organization_id, created_at, updated_at';

async function orgExists(c: Context<AppContext>, orgId: string): Promise<boolean> {
  return Boolean(
    await c.env.DB.prepare(`SELECT 1 AS ok FROM organizations WHERE id = ?`).bind(orgId).first()
  );
}

async function findMember(c: Context<AppContext>, orgId: string, userId: string) {
  return c.env.DB.prepare(
    `SELECT ${MEMBER_COLS} FROM users WHERE id = ? AND organization_id = ? AND deleted_at IS NULL`
  )
    .bind(userId, orgId)
    .first<Record<string, unknown>>();
}

systemRoutes.get('/organizations/:id/members', async (c) => {
  const orgId = c.req.param('id');
  if (!isValidUUID(orgId)) return c.json({ error: 'invalid organization ID' }, 400);
  if (!(await orgExists(c, orgId))) return c.json({ error: 'organization not found' }, 404);

  const { results } = await c.env.DB.prepare(
    `SELECT ${MEMBER_COLS} FROM users
     WHERE organization_id = ? AND deleted_at IS NULL
     ORDER BY role = 'org_admin' DESC, first_name, last_name`
  )
    .bind(orgId)
    .all<Record<string, unknown>>();
  return c.json(results.map((r) => mapUser(r)), 200);
});

systemRoutes.post('/organizations/:id/admins', async (c) => {
  const orgId = c.req.param('id');
  if (!isValidUUID(orgId)) return c.json({ error: 'invalid organization ID' }, 400);
  let body: { email?: string; first_name?: string; last_name?: string };
  try {
    body = await c.req.json();
  } catch {
    return c.json({ error: 'invalid request body' }, 400);
  }

  const email = normalizeEmail(body.email);
  const firstName = sanitizeString(body.first_name);
  const lastName = sanitizeString(body.last_name);
  if (!email || !firstName || !lastName) {
    return c.json({ error: 'missing required fields' }, 400);
  }
  const emailErr = validateEmail(email);
  if (emailErr) return c.json({ error: emailErr }, 400);

  if (!(await orgExists(c, orgId))) return c.json({ error: 'organization not found' }, 404);

  const temporaryPassword = generateTemporaryPassword();
  const id = crypto.randomUUID();
  const now = nowIso();
  try {
    await c.env.DB.prepare(
      `INSERT INTO users (id, email, password_hash, role, first_name, last_name, is_active, must_change_password, organization_id, created_at, updated_at)
       VALUES (?, ?, ?, 'org_admin', ?, ?, 1, 1, ?, ?, ?)`
    )
      .bind(id, email, await hashPassword(temporaryPassword), firstName, lastName, orgId, now, now)
      .run();
  } catch (err) {
    if (err instanceof Error && err.message.includes('UNIQUE')) {
      return c.json({ error: 'email already exists' }, 409);
    }
    throw err;
  }

  logSecurityEvent(
    'USER_CREATED',
    c.get('user')!.userId,
    email,
    getClientIp(c.req.raw.headers),
    `support: added org_admin ${email} to organization ${orgId}`
  );

  const created = await findMember(c, orgId, id);
  return c.json({ user: mapUser(created!), temporary_password: temporaryPassword }, 201);
});

systemRoutes.post('/organizations/:id/members/:userId/reset-password', async (c) => {
  const orgId = c.req.param('id');
  const userId = c.req.param('userId');
  if (!isValidUUID(orgId) || !isValidUUID(userId)) return c.json({ error: 'invalid ID' }, 400);
  const member = await findMember(c, orgId, userId);
  if (!member) return c.json({ error: 'member not found' }, 404);

  const temporaryPassword = generateTemporaryPassword();
  const now = nowIso();
  await c.env.DB.batch([
    c.env.DB.prepare(
      `UPDATE users
       SET password_hash = ?, must_change_password = 1, failed_login_attempts = 0, locked_until = NULL, updated_at = ?
       WHERE id = ?`
    ).bind(await hashPassword(temporaryPassword), now, userId),
    c.env.DB.prepare(
      `UPDATE refresh_tokens SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL`
    ).bind(now, userId),
  ]);

  logSecurityEvent(
    'PASSWORD_RESET',
    c.get('user')!.userId,
    String(member.email),
    getClientIp(c.req.raw.headers),
    `support: reset password for ${member.email} in organization ${orgId}`
  );

  return c.json({ temporary_password: temporaryPassword }, 200);
});

systemRoutes.put('/organizations/:id/members/:userId/status', async (c) => {
  const orgId = c.req.param('id');
  const userId = c.req.param('userId');
  if (!isValidUUID(orgId) || !isValidUUID(userId)) return c.json({ error: 'invalid ID' }, 400);

  let body: { is_active?: unknown };
  try {
    body = await c.req.json();
  } catch {
    return c.json({ error: 'invalid request body' }, 400);
  }
  if (typeof body.is_active !== 'boolean') {
    return c.json({ error: 'is_active must be true or false' }, 400);
  }
  const isActive = body.is_active;

  const member = await findMember(c, orgId, userId);
  if (!member) return c.json({ error: 'member not found' }, 404);

  if (
    !isActive &&
    member.role === 'org_admin' &&
    Boolean(member.is_active) &&
    (await otherActiveOrgAdmins(c.env.DB, orgId, userId)) === 0
  ) {
    return c.json({ error: 'an organization must have at least one active admin' }, 409);
  }

  const now = nowIso();
  const statements = [
    c.env.DB.prepare(`UPDATE users SET is_active = ?, updated_at = ? WHERE id = ?`).bind(
      isActive ? 1 : 0,
      now,
      userId
    ),
  ];
  if (!isActive) {
    statements.push(
      c.env.DB.prepare(
        `UPDATE refresh_tokens SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL`
      ).bind(now, userId)
    );
  }
  await c.env.DB.batch(statements);

  logSecurityEvent(
    isActive ? 'USER_REACTIVATED' : 'USER_DEACTIVATED',
    c.get('user')!.userId,
    String(member.email),
    getClientIp(c.req.raw.headers),
    `support: ${isActive ? 'reactivated' : 'deactivated'} ${member.email} in organization ${orgId}`
  );

  const updated = await findMember(c, orgId, userId);
  return c.json(mapUser(updated!), 200);
});
