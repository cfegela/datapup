import { Hono, type Context } from 'hono';
import { getCookie, setCookie } from 'hono/cookie';
import { hashInviteCode } from '../auth/invites';
import {
  generateAccessToken,
  generateRefreshToken,
  getRefreshTokenExpiry,
  hashRefreshToken,
} from '../auth/jwt';
import {
  DUMMY_PASSWORD_HASH,
  hashPassword,
  iterationsOf,
  needsRehash,
  validatePassword,
  verifyPassword,
} from '../auth/password';
import { mapUser } from '../db/mappers';
import { authenticate } from '../middleware/auth';
import { rateLimit } from '../middleware/rateLimit';
import type { AppContext, User } from '../types';
import { getClientIp, logSecurityEvent } from '../utils/logger';
import { normalizeEmail, nowIso, sanitizeString, validateEmail } from '../utils/validation';

export const authRoutes = new Hono<AppContext>();

async function startSession(c: Context<AppContext>, user: User) {
  const accessToken = await generateAccessToken(user, c.env);
  const refreshToken = generateRefreshToken();
  const refreshTokenHash = await hashRefreshToken(refreshToken);
  const expiresAt = getRefreshTokenExpiry(c.env);

  const now = nowIso();
  await c.env.DB.batch([
    c.env.DB.prepare(
      `DELETE FROM refresh_tokens WHERE user_id = ? AND (expires_at <= ? OR revoked_at IS NOT NULL)`
    ).bind(user.id, now),
    c.env.DB.prepare(
      `INSERT INTO refresh_tokens (id, user_id, token_hash, expires_at, created_at)
       VALUES (?, ?, ?, ?, ?)`
    ).bind(crypto.randomUUID(), user.id, refreshTokenHash, expiresAt.toISOString(), now),
  ]);

  const isProd = c.env.ENVIRONMENT === 'production';
  setCookie(c, 'refresh_token', refreshToken, {
    path: '/',
    expires: expiresAt,
    httpOnly: true,
    secure: isProd,
    sameSite: 'Strict',
  });

  const { password_hash: _, ...safeUser } = user;
  return c.json({ access_token: accessToken, user: safeUser }, 200);
}

const MAX_FAILED_LOGINS = 10;
const LOCK_MINUTES = 15;
const TOO_MANY_ATTEMPTS = 'too many failed sign-in attempts, please try again later';

const loginIpLimit = rateLimit({
  limit: 30,
  windowMs: 15 * 60 * 1000,
  countWhen: (status) => status === 401 || status === 429,
});

authRoutes.post('/login', loginIpLimit, async (c) => {
  let body: { email?: string; password?: string };
  try {
    body = await c.req.json();
  } catch {
    return c.json({ error: 'invalid request body' }, 400);
  }

  const email = normalizeEmail(body.email);
  const password = typeof body.password === 'string' ? body.password : '';

  if (!email || !password) {
    return c.json({ error: 'email and password are required' }, 400);
  }

  if (validateEmail(email)) {
    return c.json({ error: 'invalid credentials' }, 401);
  }

  const row = await c.env.DB.prepare(
    `SELECT id, email, password_hash, role, first_name, last_name, is_active, must_change_password, organization_id, created_at, updated_at, locked_until
     FROM users WHERE email = ? AND deleted_at IS NULL`
  )
    .bind(email)
    .first<Record<string, unknown>>();

  const user = row ? mapUser(row, true) : null;
  const hashToCheck = user?.password_hash || DUMMY_PASSWORD_HASH;
  const passwordValid = await verifyPassword(password, hashToCheck);

  const ip = getClientIp(c.req.raw.headers);
  const now = nowIso();

  if (user && row?.locked_until && String(row.locked_until) > now) {
    logSecurityEvent('LOGIN_FAILURE', user.id, email, ip, 'account temporarily locked');
    return c.json({ error: TOO_MANY_ATTEMPTS }, 429);
  }

  if (!user || !user.is_active || !passwordValid) {
    if (user) {
      const lockUntil = new Date(Date.now() + LOCK_MINUTES * 60 * 1000).toISOString();
      await c.env.DB.prepare(
        `UPDATE users SET
           locked_until = CASE WHEN failed_login_attempts + 1 >= ? THEN ? ELSE locked_until END,
           failed_login_attempts = CASE WHEN failed_login_attempts + 1 >= ? THEN 0 ELSE failed_login_attempts + 1 END
         WHERE id = ?`
      )
        .bind(MAX_FAILED_LOGINS, lockUntil, MAX_FAILED_LOGINS, user.id)
        .run();
    }
    logSecurityEvent('LOGIN_FAILURE', user?.id ?? null, email, ip, 'invalid credentials');
    return c.json({ error: 'invalid credentials' }, 401);
  }

  await c.env.DB.prepare(
    `UPDATE users SET failed_login_attempts = 0, locked_until = NULL
     WHERE id = ? AND (failed_login_attempts <> 0 OR locked_until IS NOT NULL)`
  )
    .bind(user.id)
    .run();

  if (user.password_hash && needsRehash(user.password_hash)) {
    const upgraded = await hashPassword(password);
    if (iterationsOf(upgraded) > iterationsOf(user.password_hash)) {
      await c.env.DB.prepare(`UPDATE users SET password_hash = ? WHERE id = ? AND password_hash = ?`)
        .bind(upgraded, user.id, user.password_hash)
        .run();
    }
  }

  if (user.role !== 'system_admin' && !user.organization_id) {
    logSecurityEvent('LOGIN_FAILURE', user.id, email, ip, 'user has no organization');
    return c.json({ error: 'invalid credentials' }, 401);
  }

  logSecurityEvent('LOGIN_SUCCESS', user.id, user.email, ip, 'login successful');
  return startSession(c, user);
});

authRoutes.post(
  '/register',
  rateLimit({ limit: 20, windowMs: 15 * 60 * 1000 }),
  async (c) => {
    let body: {
      invite_code?: string;
      organization_name?: string;
      email?: string;
      password?: string;
      first_name?: string;
      last_name?: string;
    };
    try {
      body = await c.req.json();
    } catch {
      return c.json({ error: 'invalid request body' }, 400);
    }

    const inviteCode = sanitizeString(body.invite_code);
    const orgName = sanitizeString(body.organization_name);
    const email = normalizeEmail(body.email);
    const firstName = sanitizeString(body.first_name);
    const lastName = sanitizeString(body.last_name);
    const password = typeof body.password === 'string' ? body.password : '';

    if (!inviteCode || !orgName || !email || !password || !firstName || !lastName) {
      return c.json({ error: 'missing required fields' }, 400);
    }
    if (orgName.length > 100) {
      return c.json({ error: 'organization name must be 100 characters or less' }, 400);
    }
    const emailErr = validateEmail(email);
    if (emailErr) return c.json({ error: emailErr }, 400);
    const pwErr = validatePassword(password);
    if (pwErr) return c.json({ error: pwErr }, 400);

    const ip = getClientIp(c.req.raw.headers);
    const codeHash = await hashInviteCode(inviteCode);
    const now = nowIso();
    const INVALID_CODE = 'invalid or expired invite code';

    const invite = await c.env.DB.prepare(
      `SELECT id FROM org_invites
       WHERE code_hash = ? AND redeemed_at IS NULL AND revoked_at IS NULL AND expires_at > ?`
    )
      .bind(codeHash, now)
      .first<{ id: string }>();
    if (!invite) {
      logSecurityEvent('REGISTER_FAILURE', null, email, ip, 'invalid invite code');
      return c.json({ error: INVALID_CODE }, 400);
    }

    const existing = await c.env.DB.prepare(`SELECT 1 AS ok FROM users WHERE email = ?`)
      .bind(email)
      .first();
    if (existing) {
      return c.json({ error: 'email already exists' }, 409);
    }

    const orgId = crypto.randomUUID();
    const userId = crypto.randomUUID();
    const passwordHash = await hashPassword(password);
    const validInvite = `SELECT 1 FROM org_invites
       WHERE id = ? AND redeemed_at IS NULL AND revoked_at IS NULL AND expires_at > ?`;

    let results: D1Result[];
    try {
      results = await c.env.DB.batch([
        c.env.DB.prepare(
          `INSERT INTO organizations (id, name, description, created_at, updated_at)
           SELECT ?, ?, '', ?, ? WHERE EXISTS (${validInvite})`
        ).bind(orgId, orgName, now, now, invite.id, now),
        c.env.DB.prepare(
          `INSERT INTO users (id, email, password_hash, role, first_name, last_name, is_active, must_change_password, organization_id, created_at, updated_at)
           SELECT ?, ?, ?, 'org_admin', ?, ?, 1, 0, ?, ?, ?
           WHERE EXISTS (SELECT 1 FROM organizations WHERE id = ?)`
        ).bind(userId, email, passwordHash, firstName, lastName, orgId, now, now, orgId),
        c.env.DB.prepare(
          `UPDATE org_invites SET redeemed_at = ?, redeemed_by_user_id = ?, organization_id = ?
           WHERE id = ? AND redeemed_at IS NULL AND revoked_at IS NULL AND expires_at > ?
             AND EXISTS (SELECT 1 FROM users WHERE id = ?)`
        ).bind(now, userId, orgId, invite.id, now, userId),
      ]);
    } catch (err) {
      const msg = err instanceof Error ? err.message : '';
      if (msg.includes('UNIQUE')) {
        return c.json({ error: 'email already exists' }, 409);
      }
      throw err;
    }

    if ((results[2]?.meta.changes ?? 0) !== 1) {
      logSecurityEvent('REGISTER_FAILURE', null, email, ip, 'invite consumed concurrently');
      return c.json({ error: INVALID_CODE }, 400);
    }

    logSecurityEvent(
      'ORG_REGISTERED',
      userId,
      email,
      ip,
      `created organization ${orgName} (${orgId}) with invite ${invite.id}`
    );

    return startSession(c, {
      id: userId,
      email,
      role: 'org_admin',
      first_name: firstName,
      last_name: lastName,
      is_active: true,
      must_change_password: false,
      organization_id: orgId,
      created_at: now,
      updated_at: now,
    });
  }
);

authRoutes.post('/refresh', async (c) => {
  const cookieToken = getCookie(c, 'refresh_token');
  if (!cookieToken) {
    return c.json({ error: 'refresh token not found' }, 401);
  }

  const tokenHash = await hashRefreshToken(cookieToken);
  const now = nowIso();

  const storedToken = await c.env.DB.prepare(
    `SELECT id, user_id, token_hash, expires_at, revoked_at, created_at
     FROM refresh_tokens
     WHERE token_hash = ? AND revoked_at IS NULL AND expires_at > ?`
  )
    .bind(tokenHash, now)
    .first<Record<string, unknown>>();

  if (!storedToken) {
    return c.json({ error: 'invalid or expired refresh token' }, 401);
  }

  const userRow = await c.env.DB.prepare(
    `SELECT id, email, role, first_name, last_name, is_active, must_change_password, organization_id, created_at, updated_at
     FROM users WHERE id = ? AND deleted_at IS NULL`
  )
    .bind(String(storedToken.user_id))
    .first<Record<string, unknown>>();

  if (!userRow) {
    return c.json({ error: 'user not found' }, 401);
  }

  const user = mapUser(userRow);
  if (!user.is_active) {
    return c.json({ error: 'account is inactive' }, 401);
  }
  if (user.role !== 'system_admin' && !user.organization_id) {
    return c.json({ error: 'account has no organization' }, 401);
  }

  const accessToken = await generateAccessToken(user, c.env);
  const newRefreshToken = generateRefreshToken();
  const newRefreshTokenHash = await hashRefreshToken(newRefreshToken);
  const newExpiresAt = getRefreshTokenExpiry(c.env);

  await c.env.DB.batch([
    c.env.DB.prepare(`UPDATE refresh_tokens SET revoked_at = ? WHERE token_hash = ?`).bind(
      now,
      tokenHash
    ),
    c.env.DB.prepare(
      `INSERT INTO refresh_tokens (id, user_id, token_hash, expires_at, created_at)
       VALUES (?, ?, ?, ?, ?)`
    ).bind(crypto.randomUUID(), user.id, newRefreshTokenHash, newExpiresAt.toISOString(), now),
  ]);

  const isProd = c.env.ENVIRONMENT === 'production';
  setCookie(c, 'refresh_token', newRefreshToken, {
    path: '/',
    expires: newExpiresAt,
    httpOnly: true,
    secure: isProd,
    sameSite: 'Strict',
  });

  logSecurityEvent('TOKEN_REFRESH', user.id, user.email, getClientIp(c.req.raw.headers), 'token refreshed');

  return c.json({ access_token: accessToken, user }, 200);
});

authRoutes.post('/logout', authenticate, async (c) => {
  const authUser = c.get('user')!;

  await c.env.DB.prepare(
    `UPDATE refresh_tokens SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL`
  )
    .bind(nowIso(), authUser.userId)
    .run();

  logSecurityEvent('LOGOUT', authUser.userId, '', getClientIp(c.req.raw.headers), 'user logged out');

  const isProd = c.env.ENVIRONMENT === 'production';
  setCookie(c, 'refresh_token', '', {
    path: '/',
    expires: new Date(0),
    httpOnly: true,
    secure: isProd,
    sameSite: 'Strict',
  });

  return c.body(null, 204);
});

authRoutes.get('/me', authenticate, async (c) => {
  const authUser = c.get('user')!;
  const row = await c.env.DB.prepare(
    `SELECT id, email, role, first_name, last_name, is_active, must_change_password, organization_id, created_at, updated_at
     FROM users WHERE id = ? AND deleted_at IS NULL`
  )
    .bind(authUser.userId)
    .first<Record<string, unknown>>();

  if (!row) {
    return c.json({ error: 'user not found' }, 404);
  }

  return c.json(mapUser(row), 200);
});

authRoutes.put('/password', authenticate, async (c) => {
  const authUser = c.get('user')!;
  let body: { current_password?: string; new_password?: string };
  try {
    body = await c.req.json();
  } catch {
    return c.json({ error: 'invalid request body' }, 400);
  }

  const currentPassword = typeof body.current_password === 'string' ? body.current_password : '';
  const newPassword = typeof body.new_password === 'string' ? body.new_password : '';

  if (!currentPassword || !newPassword) {
    return c.json({ error: 'current password and new password are required' }, 400);
  }

  const validationError = validatePassword(newPassword);
  if (validationError) {
    return c.json({ error: validationError }, 400);
  }

  const row = await c.env.DB.prepare(
    `SELECT id, email, password_hash, role, first_name, last_name, is_active, must_change_password, organization_id, created_at, updated_at
     FROM users WHERE id = ?`
  )
    .bind(authUser.userId)
    .first<Record<string, unknown>>();

  if (!row) {
    return c.json({ error: 'user not found' }, 404);
  }

  const user = mapUser(row, true);
  const valid = await verifyPassword(currentPassword, user.password_hash || '');
  if (!valid) {
    return c.json({ error: 'current password is incorrect' }, 401);
  }

  const newHash = await hashPassword(newPassword);
  const now = nowIso();
  const cookieToken = getCookie(c, 'refresh_token');
  const keepHash = cookieToken ? await hashRefreshToken(cookieToken) : '';

  await c.env.DB.batch([
    c.env.DB.prepare(
      `UPDATE users SET password_hash = ?, must_change_password = 0, updated_at = ? WHERE id = ?`
    ).bind(newHash, now, authUser.userId),
    c.env.DB.prepare(
      `UPDATE refresh_tokens SET revoked_at = ?
       WHERE user_id = ? AND revoked_at IS NULL AND token_hash <> ?`
    ).bind(now, authUser.userId, keepHash),
  ]);

  logSecurityEvent(
    'PASSWORD_CHANGE',
    authUser.userId,
    user.email,
    getClientIp(c.req.raw.headers),
    'password changed successfully'
  );

  return c.body(null, 204);
});
