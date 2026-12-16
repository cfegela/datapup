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

const BLOCKED_WEBHOOK_HOSTS = new Set([
  'localhost',
  'localhost.localdomain',
  '0.0.0.0',
  'metadata.google.internal',
  'metadata',
  'datapup.io',
  'www.datapup.io',
]);

function isPrivateOrReservedIpv4(host: string): boolean {
  const m = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!m) return false;
  const [a, b, c, d] = [Number(m[1]), Number(m[2]), Number(m[3]), Number(m[4])];
  if (a > 255 || b > 255 || c > 255 || d > 255) return true;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 169 && b === 254) return true; // link-local & cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
  if (a >= 224) return true; // multicast / reserved
  return false;
}

function isPrivateOrReservedIpv6(host: string): boolean {
  if (!host.startsWith('[') || !host.endsWith(']')) return false;
  const inner = host.slice(1, -1).toLowerCase();
  if (inner === '::' || inner === '::1') return true;
  if (inner.startsWith('fe80:') || inner.startsWith('fc') || inner.startsWith('fd')) return true;
  if (inner.startsWith('::ffff:')) {
    const v4 = inner.slice(7);
    if (isPrivateOrReservedIpv4(v4)) return true;
  }
  return false;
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
  if (parsed.protocol !== 'https:') {
    return 'webhook URL must use https';
  }
  if (parsed.username || parsed.password) {
    return 'webhook URL must not include embedded credentials';
  }
  const host = parsed.hostname.toLowerCase();
  if (!host || !host.includes('.') && !host.startsWith('[')) {
    return 'webhook URL must target a public hostname';
  }
  if (
    BLOCKED_WEBHOOK_HOSTS.has(host) ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    host.endsWith('.localhost') ||
    isPrivateOrReservedIpv4(host) ||
    isPrivateOrReservedIpv6(host)
  ) {
    return 'webhook URL cannot target private, loopback, or reserved hosts';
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
