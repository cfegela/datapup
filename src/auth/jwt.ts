import { sign, verify } from 'hono/jwt';
import { USER_ROLES, type AuthUser, type Env, type User, type UserRole } from '../types';

function toBase64Url(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function getAccessExpiryMinutes(env: Env): number {
  const parsed = Number.parseInt(env.JWT_ACCESS_EXPIRY_MIN || '15', 10);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : 15;
}

export function getRefreshExpiryDays(env: Env): number {
  const parsed = Number.parseInt(env.JWT_REFRESH_EXPIRY_DAY || '7', 10);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : 7;
}

export async function generateAccessToken(user: User, env: Env): Promise<string> {
  const nowSec = Math.floor(Date.now() / 1000);
  const expSec = nowSec + getAccessExpiryMinutes(env) * 60;

  return sign(
    {
      user_id: user.id,
      email: user.email,
      role: user.role,
      organization_id: user.organization_id ?? null,
      sub: user.id,
      iat: nowSec,
      exp: expSec,
    },
    env.JWT_ACCESS_SECRET,
    'HS256'
  );
}

export async function verifyAccessToken(token: string, env: Env): Promise<AuthUser | null> {
  try {
    const payload = await verify(token, env.JWT_ACCESS_SECRET, 'HS256');
    const userId = typeof payload.user_id === 'string' ? payload.user_id : null;
    const email = typeof payload.email === 'string' ? payload.email : null;
    const role = USER_ROLES.includes(payload.role as UserRole) ? (payload.role as UserRole) : null;
    const organizationId = typeof payload.organization_id === 'string' ? payload.organization_id : null;

    if (!userId || !email || !role) {
      return null;
    }
    if (role !== 'system_admin' && !organizationId) {
      return null;
    }

    return {
      userId,
      email,
      role,
      organizationId: role === 'system_admin' ? null : organizationId,
    };
  } catch {
    return null;
  }
}

export function generateRefreshToken(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  return toBase64Url(bytes);
}

export async function hashRefreshToken(token: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(token));
  return toBase64Url(new Uint8Array(digest));
}

export function getRefreshTokenExpiry(env: Env): Date {
  const days = getRefreshExpiryDays(env);
  return new Date(Date.now() + days * 24 * 60 * 60 * 1000);
}
