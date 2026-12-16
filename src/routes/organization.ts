/**
 * Organization user management (role: org_admin). Every query is pinned to the
 * caller's organization; any organization_id in a request body is ignored.
 */
import { Hono, type Context } from 'hono';
import { hashPassword, validatePassword } from '../auth/password';
import { mapUser } from '../db/mappers';
import { authenticate, organizationIdOf, requireOrganization, requireRole } from '../middleware/auth';
import type { AppContext, UserRole } from '../types';
import { getClientIp, logSecurityEvent } from '../utils/logger';
import { isValidUUID, normalizeEmail, nowIso, sanitizeString, validateEmail } from '../utils/validation';

const USER_COLS =
  'id, email, role, first_name, last_name, is_active, must_change_password, organization_id, created_at, updated_at';

const ORG_ROLES: readonly UserRole[] = ['org_admin', 'user'];

export async function otherActiveOrgAdmins(
  db: D1Database,
  organizationId: string,
  excludeUserId: string
): Promise<number> {
  const row = await db
    .prepare(
      `SELECT COUNT(*) AS cnt FROM users
       WHERE organization_id = ? AND role = 'org_admin' AND is_active = 1 AND deleted_at IS NULL AND id <> ?`
    )
    .bind(organizationId, excludeUserId)
    .first<{ cnt: number }>();
  return Number(row?.cnt ?? 0);
}

async function readJson<T>(c: Context<AppContext>): Promise<T | null> {
  try {
    return (await c.req.json()) as T;
  } catch {
    return null;
  }
}

async function findUser(
  c: Context<AppContext>,
  id: string,
  includePasswordHash = false
): Promise<Record<string, unknown> | null> {
  const cols = includePasswordHash ? `${USER_COLS}, password_hash` : USER_COLS;
  return c.env.DB.prepare(
    `SELECT ${cols} FROM users WHERE id = ? AND organization_id = ? AND deleted_at IS NULL`
  )
    .bind(id, organizationIdOf(c.get('user')))
    .first<Record<string, unknown>>();
}

export const organizationRoutes = new Hono<AppContext>();
organizationRoutes.use('*', authenticate, requireOrganization, requireRole('org_admin'));

organizationRoutes.get('/users', async (c) => {
  const { results } = await c.env.DB.prepare(
    `SELECT ${USER_COLS} FROM users WHERE organization_id = ? AND deleted_at IS NULL ORDER BY created_at DESC`
  )
    .bind(organizationIdOf(c.get('user')))
    .all<Record<string, unknown>>();
  return c.json(results.map((r) => mapUser(r)), 200);
});

organizationRoutes.get('/users/:id', async (c) => {
  const id = c.req.param('id');
  if (!isValidUUID(id)) return c.json({ error: 'invalid user ID' }, 400);
  const row = await findUser(c, id);
  if (!row) return c.json({ error: 'user not found' }, 404);
  return c.json(mapUser(row), 200);
});

organizationRoutes.post('/users', async (c) => {
  const body = await readJson<{
    email?: string;
    password?: string;
    role?: string;
    first_name?: string;
    last_name?: string;
  }>(c);
  if (!body) return c.json({ error: 'invalid request body' }, 400);

  const email = normalizeEmail(body.email);
  const firstName = sanitizeString(body.first_name);
  const lastName = sanitizeString(body.last_name);
  const password = typeof body.password === 'string' ? body.password : '';

  if (!email || !password || !firstName || !lastName) {
    return c.json({ error: 'missing required fields' }, 400);
  }

  const emailErr = validateEmail(email);
  if (emailErr) return c.json({ error: emailErr }, 400);

  const pwErr = validatePassword(password);
  if (pwErr) return c.json({ error: pwErr }, 400);

  const role = (body.role ?? 'user') as UserRole;
  if (!ORG_ROLES.includes(role)) {
    return c.json({ error: 'invalid role' }, 400);
  }

  const orgId = organizationIdOf(c.get('user'));
  const passwordHash = await hashPassword(password);
  const id = crypto.randomUUID();
  const now = nowIso();

  try {
    await c.env.DB.prepare(
      `INSERT INTO users (id, email, password_hash, role, first_name, last_name, is_active, must_change_password, organization_id, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, 1, 1, ?, ?, ?)`
    )
      .bind(id, email, passwordHash, role, firstName, lastName, orgId, now, now)
      .run();
  } catch (err) {
    const msg = err instanceof Error ? err.message : '';
    if (msg.includes('UNIQUE')) {
      return c.json({ error: 'email already exists' }, 409);
    }
    return c.json({ error: 'failed to create user' }, 500);
  }

  const authUser = c.get('user')!;
  logSecurityEvent(
    'USER_CREATED',
    authUser.userId,
    email,
    getClientIp(c.req.raw.headers),
    `created user ${email} with role ${role} in organization ${orgId}`
  );

  return c.json(
    mapUser({
      id,
      email,
      role,
      first_name: firstName,
      last_name: lastName,
      is_active: 1,
      must_change_password: 1,
      organization_id: orgId,
      created_at: now,
      updated_at: now,
    }),
    201
  );
});

organizationRoutes.put('/users/:id', async (c) => {
  const id = c.req.param('id');
  if (!isValidUUID(id)) return c.json({ error: 'invalid user ID' }, 400);

  const existingRow = await findUser(c, id, true);
  if (!existingRow) return c.json({ error: 'user not found' }, 404);

  const body = await readJson<{
    email?: string;
    password?: string;
    role?: string;
    first_name?: string;
    last_name?: string;
    is_active?: boolean;
  }>(c);
  if (!body) return c.json({ error: 'invalid request body' }, 400);

  const authUser = c.get('user')!;
  const existing = mapUser(existingRow, true);
  const isSelf = existing.id === authUser.userId;

  let email = existing.email;
  let firstName = existing.first_name;
  let lastName = existing.last_name;
  let role = existing.role;
  let passwordHash = existing.password_hash || '';
  let mustChangePassword = existing.must_change_password;

  const newEmail = normalizeEmail(body.email);
  if (newEmail) {
    const emailErr = validateEmail(newEmail);
    if (emailErr) return c.json({ error: emailErr }, 400);
    email = newEmail;
  }

  if (body.role !== undefined && body.role !== existing.role) {
    const newRole = body.role as UserRole;
    if (!ORG_ROLES.includes(newRole)) return c.json({ error: 'invalid role' }, 400);
    if (isSelf) return c.json({ error: 'you cannot change your own role' }, 400);
    role = newRole;
  }

  const newFirst = sanitizeString(body.first_name);
  if (newFirst) firstName = newFirst;
  const newLast = sanitizeString(body.last_name);
  if (newLast) lastName = newLast;

  const isActive = body.is_active !== undefined ? Boolean(body.is_active) : existing.is_active;
  if (isSelf && !isActive) {
    return c.json({ error: 'you cannot deactivate your own account' }, 400);
  }

  const losesAdmin =
    existing.role === 'org_admin' && existing.is_active && (role !== 'org_admin' || !isActive);
  if (
    losesAdmin &&
    existing.organization_id &&
    (await otherActiveOrgAdmins(c.env.DB, existing.organization_id, existing.id)) === 0
  ) {
    return c.json({ error: 'an organization must have at least one active admin' }, 409);
  }

  if (body.password) {
    const pwErr = validatePassword(body.password);
    if (pwErr) return c.json({ error: pwErr }, 400);
    passwordHash = await hashPassword(body.password);
    mustChangePassword = true;
  }

  const now = nowIso();
  const endSessions = Boolean(body.password) || (existing.is_active && !isActive);
  try {
    const statements = [
      c.env.DB.prepare(
        `UPDATE users
         SET email = ?, password_hash = ?, role = ?, first_name = ?, last_name = ?, is_active = ?, must_change_password = ?, updated_at = ?
         WHERE id = ?`
      ).bind(
        email,
        passwordHash,
        role,
        firstName,
        lastName,
        isActive ? 1 : 0,
        mustChangePassword ? 1 : 0,
        now,
        id
      ),
    ];
    if (endSessions) {
      statements.push(
        c.env.DB.prepare(
          `UPDATE refresh_tokens SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL`
        ).bind(now, id)
      );
    }
    await c.env.DB.batch(statements);
  } catch (err) {
    const msg = err instanceof Error ? err.message : '';
    if (msg.includes('UNIQUE')) {
      return c.json({ error: 'email already exists' }, 409);
    }
    return c.json({ error: 'failed to update user' }, 500);
  }

  logSecurityEvent(
    'USER_UPDATED',
    authUser.userId,
    email,
    getClientIp(c.req.raw.headers),
    `updated user ${email}`
  );

  return c.json(
    mapUser({
      id,
      email,
      role,
      first_name: firstName,
      last_name: lastName,
      is_active: isActive ? 1 : 0,
      must_change_password: mustChangePassword ? 1 : 0,
      organization_id: existing.organization_id,
      created_at: existing.created_at,
      updated_at: now,
    }),
    200
  );
});

organizationRoutes.delete('/users/:id', async (c) => {
  const id = c.req.param('id');
  if (!isValidUUID(id)) return c.json({ error: 'invalid user ID' }, 400);

  const authUser = c.get('user')!;
  if (id === authUser.userId) {
    return c.json({ error: 'you cannot delete your own account' }, 400);
  }

  const row = await findUser(c, id);
  if (!row) return c.json({ error: 'user not found' }, 404);
  const existing = mapUser(row);

  if (
    existing.role === 'org_admin' &&
    existing.is_active &&
    existing.organization_id &&
    (await otherActiveOrgAdmins(c.env.DB, existing.organization_id, existing.id)) === 0
  ) {
    return c.json({ error: 'an organization must have at least one active admin' }, 409);
  }

  const now = nowIso();
  await c.env.DB.batch([
    c.env.DB.prepare(`DELETE FROM refresh_tokens WHERE user_id = ?`).bind(id),
    c.env.DB.prepare(
      `UPDATE users
       SET deleted_at = ?, is_active = 0, must_change_password = 0,
           email = ?, password_hash = '!deleted', updated_at = ?
       WHERE id = ?`
    ).bind(now, `deleted+${id}@deleted.invalid`, now, id),
  ]);

  logSecurityEvent(
    'USER_DELETED',
    authUser.userId,
    existing.email,
    getClientIp(c.req.raw.headers),
    `deleted user ${existing.email}`
  );

  return c.body(null, 204);
});
