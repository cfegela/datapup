/**
 * AES-256-GCM encryption for Cloudflare API tokens and webhook signing secrets.
 * Uses Web Crypto with a 32-byte base64 key stored in `env.TOKEN_ENCRYPTION_KEY`.
 */

function toBase64(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

function fromBase64(b64: string): Uint8Array {
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

async function importAesKey(keyMaterialBase64: string): Promise<CryptoKey> {
  if (!keyMaterialBase64) {
    throw new Error('TOKEN_ENCRYPTION_KEY is not configured');
  }
  let raw: Uint8Array;
  try {
    raw = fromBase64(keyMaterialBase64.trim());
  } catch {
    throw new Error('TOKEN_ENCRYPTION_KEY must be valid base64');
  }
  // If key is not exactly 32 bytes (e.g., dev passphrase), derive a 32-byte key via SHA-256.
  const keyBytes =
    raw.length === 32
      ? raw
      : new Uint8Array(await crypto.subtle.digest('SHA-256', raw));

  return crypto.subtle.importKey('raw', keyBytes, { name: 'AES-GCM' }, false, [
    'encrypt',
    'decrypt',
  ]);
}

export interface EncryptedPayload {
  ciphertext: string;
  iv: string;
}

export async function encryptSecret(
  plaintext: string,
  keyMaterialBase64: string
): Promise<EncryptedPayload> {
  const key = await importAesKey(keyMaterialBase64);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const encoded = new TextEncoder().encode(plaintext);
  const encrypted = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, encoded);
  return {
    ciphertext: toBase64(new Uint8Array(encrypted)),
    iv: toBase64(iv),
  };
}

export async function decryptSecret(
  ciphertextBase64: string,
  ivBase64: string,
  keyMaterialBase64: string
): Promise<string> {
  const key = await importAesKey(keyMaterialBase64);
  const iv = fromBase64(ivBase64);
  const ciphertext = fromBase64(ciphertextBase64);
  const decrypted = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, ciphertext);
  return new TextDecoder().decode(decrypted);
}

export async function signHmacSha256(payload: string, secret: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const sig = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(payload));
  return Array.from(new Uint8Array(sig), (b) => b.toString(16).padStart(2, '0')).join('');
}
