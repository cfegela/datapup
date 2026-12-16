const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const EMAIL_REGEX = /^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$/;
const CF_ACCOUNT_ID_REGEX = /^[0-9a-f]{32}$/i;

export function isValidUUID(value: string | undefined | null): value is string {
  return typeof value === 'string' && UUID_REGEX.test(value);
}

export function isValidCfAccountId(value: string | undefined | null): value is string {
  return typeof value === 'string' && CF_ACCOUNT_ID_REGEX.test(value.trim());
}

export function sanitizeString(value: unknown): string {
  if (typeof value !== 'string') return '';
  return value.trim();
}

export function normalizeEmail(value: unknown): string {
  return typeof value === 'string' ? value.trim().toLowerCase() : '';
}

export function validateEmail(email: string): string | null {
  const normalized = email.trim().toLowerCase();
  if (!normalized) return 'email is required';
  if (normalized.length > 254) return 'email must not exceed 254 characters';
  if (!EMAIL_REGEX.test(normalized)) return 'invalid email format';
  return null;
}

export function validateWebhookUrl(rawUrl: string): string | null {
  const trimmed = rawUrl.trim();
  if (!trimmed) return 'webhook URL is required';
  if (trimmed.length > 2048) return 'webhook URL is too long';
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return 'invalid webhook URL';
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    return 'webhook URL must use http or https';
  }
  return null;
}

export function nowIso(): string {
  return new Date().toISOString();
}

export function parseFiniteNumber(value: unknown): number | null {
  if (typeof value !== 'number' && typeof value !== 'string') return null;
  if (typeof value === 'string' && value.trim() === '') return null;
  const n = Number(value);
  return Number.isFinite(n) ? n : null;
}

export function safeJsonParse<T>(raw: unknown, fallback: T): T {
  if (typeof raw !== 'string' || !raw) return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}
