export const PBKDF2_ITERATIONS = 100_000;
const HASH_BITS = 256;
const SALT_BYTES = 16;

export const DUMMY_PASSWORD_HASH =
  'pbkdf2_sha256$100000$EF3wi2CQ1861CXejHjp13A$fwW7FCWxfBsoUgDl5XZZPnk92EhSIV8uUfRza0n3TCU';

async function deriveBits(password: string, salt: Uint8Array, iterations: number, bits: number) {
  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(password),
    'PBKDF2',
    false,
    ['deriveBits']
  );
  return crypto.subtle.deriveBits(
    { name: 'PBKDF2', hash: 'SHA-256', salt, iterations },
    keyMaterial,
    bits
  );
}

const COMMON_PASSWORDS = new Set([
  'password',
  'password1',
  'password123',
  '12345678',
  '123456789',
  'qwerty',
  'qwerty123',
  'admin',
  'admin123',
  'welcome',
  'welcome1',
  'letmein',
  'monkey',
  'dragon',
  'master',
  'sunshine',
  'princess',
  'football',
  'iloveyou',
  'trustno1',
]);

function toBase64Url(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function fromBase64Url(str: string): Uint8Array {
  const padded = str.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (str.length % 4)) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function timingSafeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

export async function hashPassword(password: string): Promise<string> {
  const salt = crypto.getRandomValues(new Uint8Array(SALT_BYTES));
  const derivedBits = await deriveBits(password, salt, PBKDF2_ITERATIONS, HASH_BITS);
  return `pbkdf2_sha256$${PBKDF2_ITERATIONS}$${toBase64Url(salt)}$${toBase64Url(
    new Uint8Array(derivedBits)
  )}`;
}

export function iterationsOf(storedHash: string): number {
  const iterations = Number.parseInt(storedHash.split('$')[1] ?? '', 10);
  return Number.isFinite(iterations) ? iterations : 0;
}

export function needsRehash(storedHash: string): boolean {
  const iterations = iterationsOf(storedHash);
  return iterations > 0 && iterations < PBKDF2_ITERATIONS;
}

export async function verifyPassword(password: string, storedHash: string): Promise<boolean> {
  const parts = storedHash.split('$');
  if (parts.length !== 4 || parts[0] !== 'pbkdf2_sha256') {
    return false;
  }

  const iterations = Number.parseInt(parts[1], 10);
  if (!Number.isFinite(iterations) || iterations < 10_000 || iterations > 1_000_000) {
    return false;
  }

  let salt: Uint8Array;
  let expectedHash: Uint8Array;
  try {
    salt = fromBase64Url(parts[2]);
    expectedHash = fromBase64Url(parts[3]);
  } catch {
    return false;
  }

  let derivedBits: ArrayBuffer;
  try {
    derivedBits = await deriveBits(password, salt, iterations, expectedHash.length * 8);
  } catch {
    return false;
  }

  return timingSafeEqual(new Uint8Array(derivedBits), expectedHash);
}

export function validatePassword(password: string): string | null {
  if (password.length < 8) return 'password must be at least 8 characters long';
  if (password.length > 72) return 'password must not exceed 72 characters';
  if (COMMON_PASSWORDS.has(password.toLowerCase())) {
    return 'password is too common, please choose a stronger password';
  }

  let hasUpper = false;
  let hasLower = false;
  let hasDigit = false;
  let hasSpecial = false;

  for (const ch of password) {
    if (ch >= 'A' && ch <= 'Z') hasUpper = true;
    else if (ch >= 'a' && ch <= 'z') hasLower = true;
    else if (ch >= '0' && ch <= '9') hasDigit = true;
    else if (/[^a-zA-Z0-9\s]/.test(ch)) hasSpecial = true;
  }

  if (!hasUpper) return 'password must contain at least one uppercase letter';
  if (!hasLower) return 'password must contain at least one lowercase letter';
  if (!hasDigit) return 'password must contain at least one digit';
  if (!hasSpecial) return 'password must contain at least one special character';

  return null;
}

const TEMP_UPPER = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
const TEMP_LOWER = 'abcdefghijkmnopqrstuvwxyz';
const TEMP_DIGIT = '23456789';
const TEMP_SPECIAL = '!@#$%*?';

function randomInt(n: number): number {
  const limit = 256 - (256 % n);
  const buf = new Uint8Array(1);
  for (;;) {
    crypto.getRandomValues(buf);
    if (buf[0] < limit) return buf[0] % n;
  }
}

function randomChar(alphabet: string): string {
  return alphabet[randomInt(alphabet.length)];
}

export function generateTemporaryPassword(length = 16): string {
  const all = TEMP_UPPER + TEMP_LOWER + TEMP_DIGIT + TEMP_SPECIAL;
  const chars = [
    randomChar(TEMP_UPPER),
    randomChar(TEMP_LOWER),
    randomChar(TEMP_DIGIT),
    randomChar(TEMP_SPECIAL),
  ];
  while (chars.length < length) chars.push(randomChar(all));
  for (let i = chars.length - 1; i > 0; i--) {
    const j = randomInt(i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return chars.join('');
}
