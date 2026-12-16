import type { MiddlewareHandler } from 'hono';
import { verifyAccessToken } from '../auth/jwt';
import type { AppContext, AuthUser, UserRole } from '../types';

const PASSWORD_CHANGE_EXEMPT_PATHS = new Set([
  '/api/v1/auth/me',
  '/api/v1/auth/password',
  '/api/v1/auth/logout',
]);

export const authenticate: MiddlewareHandler<AppContext> = async (c, next) => {
  const authHeader = c.req.header('authorization');
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return c.json({ error: 'authorization header required' }, 401);
  }

  const token = authHeader.slice(7).trim();
  if (!token) {
    return c.json({ error: 'invalid authorization header' }, 401);
  }

  const claims = await verifyAccessToken(token, c.env);
  if (!claims) {
    return c.json({ error: 'invalid or expired token' }, 401);
  }

  const row = await c.env.DB.prepare(
    `SELECT email, role, organization_id, must_change_password FROM users
     WHERE id = ? AND is_active = 1 AND deleted_at IS NULL`
  )
    .bind(claims.userId)
    .first<{
      email: string;
      role: UserRole;
      organization_id: string | null;
      must_change_password: number;
    }>();

  if (!row) {
    return c.json({ error: 'invalid or expired token' }, 401);
  }
  if (row.role !== 'system_admin' && !row.organization_id) {
    return c.json({ error: 'invalid or expired token' }, 401);
  }
  if (row.must_change_password && !PASSWORD_CHANGE_EXEMPT_PATHS.has(c.req.path)) {
    return c.json({ error: 'password change required' }, 403);
  }

  c.set('user', {
    userId: claims.userId,
    email: row.email,
    role: row.role,
    organizationId: row.role === 'system_admin' ? null : row.organization_id,
  });
  await next();
};

export function requireRole(...roles: UserRole[]): MiddlewareHandler<AppContext> {
  return async (c, next) => {
    const user = c.get('user');
    if (!user) {
      return c.json({ error: 'unauthorized' }, 401);
    }
    if (!roles.includes(user.role)) {
      return c.json({ error: 'forbidden: insufficient permissions' }, 403);
    }
    await next();
  };
}

export const requireOrganization: MiddlewareHandler<AppContext> = async (c, next) => {
  const user = c.get('user');
  if (!user) {
    return c.json({ error: 'unauthorized' }, 401);
  }
  if (!user.organizationId) {
    return c.json({ error: 'forbidden: organization membership required' }, 403);
  }
  await next();
};

export function organizationIdOf(user: AuthUser | undefined): string {
  if (!user?.organizationId) {
    throw new Error('organizationIdOf called without requireOrganization');
  }
  return user.organizationId;
}

export function isOrgAdmin(user: AuthUser): boolean {
  return user.role === 'org_admin';
}
