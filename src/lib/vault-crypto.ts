/**
 * Zero-Knowledge Client-Side Cryptography for MediaVault Password Manager.
 * Uses native Web Crypto API (PBKDF2-HMAC-SHA256 + AES-256-GCM) with non-extractable keys.
 * Plaintext passwords, usernames, websites, and notes NEVER leave the user's browser.
 * Every ciphertext binds owner `userId`, `vaultId` (vault epoch), `entryId`, and crypto `version` in GCM AAD.
 */

export const VAULT_CRYPTO_VERSION = 1;
export const DEFAULT_KDF_ITERATIONS = 600_000;
export const MIN_KDF_ITERATIONS = 310_000;
export const MAX_KDF_ITERATIONS = 2_000_000;
export const MIN_MASTER_PASSPHRASE_LENGTH = 10;

const VERIFIER_SENTINEL = 'MEDIAVAULT_PASSWORD_VAULT_V1_OK';
const UUID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const CANONICAL_BASE64_PATTERN =
  /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}[AEIMQUYcgkosw048]=|[A-Za-z0-9+/][AQgw]==)?$/;

export type PasswordCategory = 'social' | 'email' | 'finance' | 'work' | 'other';

export interface PasswordEntryPayload {
  title: string;
  website: string;
  username: string;
  password: string;
  notes: string;
  category: PasswordCategory;
}

export interface SerializedVaultConfig {
  vaultId: string;
  kdfSalt: string;
  kdfIterations: number;
  verifierIv: string;
  verifierCiphertext: string;
  version: number;
}

export interface EncryptedBlob {
  id: string;
  vaultId: string;
  iv: string;
  ciphertext: string;
  version: number;
}

function getCrypto(): Crypto {
  if (typeof globalThis.crypto === 'undefined' || !globalThis.crypto.subtle) {
    throw new Error('Web Crypto API is unavailable in this environment (HTTPS required)');
  }
  return globalThis.crypto;
}

function generateUuid(): string {
  const cryptoApi = getCrypto();
  if (typeof cryptoApi.randomUUID === 'function') {
    return cryptoApi.randomUUID();
  }
  const bytes = randomBytes(16);
  bytes[6] = (bytes[6]! & 0x0f) | 0x40;
  bytes[8] = (bytes[8]! & 0x3f) | 0x80;
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

export function isCanonicalBase64(b64: string): boolean {
  return b64.length > 0 && b64.length % 4 === 0 && CANONICAL_BASE64_PATTERN.test(b64);
}

export function bytesToBase64(bytes: Uint8Array): string {
  if (typeof Buffer !== 'undefined') {
    return Buffer.from(bytes).toString('base64');
  }
  let binary = '';
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]!);
  }
  return btoa(binary);
}

export function base64ToBytes(b64: string): Uint8Array<ArrayBuffer> {
  if (!isCanonicalBase64(b64)) {
    throw new Error('Invalid base64 encoding');
  }
  if (typeof Buffer !== 'undefined') {
    const buf = Buffer.from(b64, 'base64');
    const out = new Uint8Array(new ArrayBuffer(buf.length));
    out.set(buf);
    return out;
  }
  const binary = atob(b64);
  const out = new Uint8Array(new ArrayBuffer(binary.length));
  for (let i = 0; i < binary.length; i += 1) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

function utf8Bytes(text: string): Uint8Array<ArrayBuffer> {
  const encoded = new TextEncoder().encode(text);
  const out = new Uint8Array(new ArrayBuffer(encoded.byteLength));
  out.set(encoded);
  return out;
}

function randomBytes(length: number): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(new ArrayBuffer(length));
  getCrypto().getRandomValues(out);
  return out;
}

function assertValidUuid(value: string, label: string): void {
  if (!UUID_PATTERN.test(value)) {
    throw new Error(`Invalid ${label}`);
  }
}

function buildVerifierAad(
  userId: string,
  vaultId: string,
  version: number
): Uint8Array<ArrayBuffer> {
  return utf8Bytes(`mediavault:pw-verifier:v${version}:${userId}:${vaultId}`);
}

function buildEntryAad(
  userId: string,
  vaultId: string,
  entryId: string,
  version: number
): Uint8Array<ArrayBuffer> {
  return utf8Bytes(`mediavault:pw-entry:v${version}:${userId}:${vaultId}:${entryId}`);
}

export async function deriveVaultKey(
  passphrase: string,
  salt: Uint8Array<ArrayBuffer>,
  iterations: number = DEFAULT_KDF_ITERATIONS
): Promise<CryptoKey> {
  if (!passphrase || passphrase.length < MIN_MASTER_PASSPHRASE_LENGTH) {
    throw new Error(`Master passphrase must be at least ${MIN_MASTER_PASSPHRASE_LENGTH} characters`);
  }
  if (
    !Number.isInteger(iterations) ||
    iterations < MIN_KDF_ITERATIONS ||
    iterations > MAX_KDF_ITERATIONS
  ) {
    throw new Error('Unsafe KDF iteration count');
  }
  if (salt.byteLength < 16 || salt.byteLength > 32) {
    throw new Error('Invalid KDF salt length');
  }

  const cryptoApi = getCrypto();
  const passphraseBytes = utf8Bytes(passphrase);
  try {
    const baseKey = await cryptoApi.subtle.importKey(
      'raw',
      passphraseBytes,
      'PBKDF2',
      false,
      ['deriveKey']
    );

    // Non-extractable AES-256-GCM key: raw key material can never be exported to JS/storage
    return await cryptoApi.subtle.deriveKey(
      {
        name: 'PBKDF2',
        salt,
        iterations,
        hash: 'SHA-256',
      },
      baseKey,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    );
  } finally {
    passphraseBytes.fill(0);
  }
}

/**
 * Generates a fresh vault epoch UUID + salt, derives the non-extractable AES-256-GCM vault key,
 * and produces an authenticated verifier payload bound to (userId, vaultId, version).
 */
export async function initializeVaultCrypto(
  passphrase: string,
  userId: string,
  iterations: number = DEFAULT_KDF_ITERATIONS
): Promise<{ key: CryptoKey; config: SerializedVaultConfig }> {
  const vaultId = generateUuid();
  const salt = randomBytes(16);
  const key = await deriveVaultKey(passphrase, salt, iterations);
  const verifierIv = randomBytes(12);
  const plaintext = utf8Bytes(
    JSON.stringify({
      check: VERIFIER_SENTINEL,
      uid: userId,
      vaultId,
      version: VAULT_CRYPTO_VERSION,
    })
  );

  try {
    const ciphertextBuf = await getCrypto().subtle.encrypt(
      {
        name: 'AES-GCM',
        iv: verifierIv,
        additionalData: buildVerifierAad(userId, vaultId, VAULT_CRYPTO_VERSION),
      },
      key,
      plaintext
    );

    return {
      key,
      config: {
        vaultId,
        kdfSalt: bytesToBase64(salt),
        kdfIterations: iterations,
        verifierIv: bytesToBase64(verifierIv),
        verifierCiphertext: bytesToBase64(new Uint8Array(ciphertextBuf)),
        version: VAULT_CRYPTO_VERSION,
      },
    };
  } finally {
    plaintext.fill(0);
  }
}

/**
 * Derives the vault key from the user's master passphrase and verifies it against
 * the stored AES-GCM verifier sentinel bound to (userId, vaultId, version).
 */
export async function unlockVaultCrypto(
  passphrase: string,
  userId: string,
  config: SerializedVaultConfig
): Promise<CryptoKey> {
  if (config.version !== VAULT_CRYPTO_VERSION) {
    throw new Error('Unsupported password vault encryption version');
  }
  assertValidUuid(config.vaultId, 'vaultId');

  let salt: Uint8Array<ArrayBuffer>;
  let iv: Uint8Array<ArrayBuffer>;
  let ciphertext: Uint8Array<ArrayBuffer>;
  try {
    salt = base64ToBytes(config.kdfSalt);
    iv = base64ToBytes(config.verifierIv);
    ciphertext = base64ToBytes(config.verifierCiphertext);
  } catch {
    throw new Error('Corrupted vault verifier parameters');
  }
  if (iv.byteLength !== 12) {
    throw new Error('Corrupted vault verifier parameters');
  }

  const key = await deriveVaultKey(passphrase, salt, config.kdfIterations);
  try {
    const plainBuf = await getCrypto().subtle.decrypt(
      {
        name: 'AES-GCM',
        iv,
        additionalData: buildVerifierAad(userId, config.vaultId, config.version),
      },
      key,
      ciphertext
    );
    const plainBytes = new Uint8Array(plainBuf);
    try {
      const parsed = JSON.parse(new TextDecoder().decode(plainBytes)) as {
        check?: unknown;
        uid?: unknown;
        vaultId?: unknown;
        version?: unknown;
      };
      if (
        parsed.check !== VERIFIER_SENTINEL ||
        parsed.uid !== userId ||
        parsed.vaultId !== config.vaultId ||
        parsed.version !== VAULT_CRYPTO_VERSION
      ) {
        throw new Error('Invalid passphrase');
      }
      return key;
    } finally {
      plainBytes.fill(0);
    }
  } catch {
    throw new Error('Incorrect master passphrase');
  }
}

/**
 * Encrypts a password entry payload client-side with a fresh random 96-bit AES-GCM IV
 * and AAD bound to (userId, vaultId, entryId, version).
 */
export async function encryptPasswordEntry(
  key: CryptoKey,
  ctx: { userId: string; vaultId: string; entryId?: string },
  payload: PasswordEntryPayload
): Promise<EncryptedBlob> {
  assertValidUuid(ctx.vaultId, 'vaultId');
  const entryId = ctx.entryId ?? generateUuid();
  assertValidUuid(entryId, 'entryId');

  const iv = randomBytes(12);
  const sanitizedPayload: PasswordEntryPayload = {
    title: payload.title.trim().slice(0, 120),
    website: payload.website.trim().slice(0, 300),
    username: payload.username.trim().slice(0, 200),
    password: payload.password.slice(0, 512),
    notes: payload.notes.trim().slice(0, 2000),
    category: payload.category,
  };

  const plaintext = utf8Bytes(JSON.stringify(sanitizedPayload));
  try {
    const ciphertextBuf = await getCrypto().subtle.encrypt(
      {
        name: 'AES-GCM',
        iv,
        additionalData: buildEntryAad(ctx.userId, ctx.vaultId, entryId, VAULT_CRYPTO_VERSION),
      },
      key,
      plaintext
    );

    return {
      id: entryId,
      vaultId: ctx.vaultId,
      iv: bytesToBase64(iv),
      ciphertext: bytesToBase64(new Uint8Array(ciphertextBuf)),
      version: VAULT_CRYPTO_VERSION,
    };
  } finally {
    plaintext.fill(0);
  }
}

const ALLOWED_CATEGORIES = new Set<PasswordCategory>([
  'social',
  'email',
  'finance',
  'work',
  'other',
]);

export async function decryptPasswordEntry(
  key: CryptoKey,
  ctx: { userId: string; vaultId: string },
  blob: { id: string; vaultId: string; iv: string; ciphertext: string; version: number }
): Promise<PasswordEntryPayload> {
  if (blob.version !== VAULT_CRYPTO_VERSION) {
    throw new Error('Unsupported entry encryption version');
  }
  assertValidUuid(ctx.vaultId, 'vaultId');
  assertValidUuid(blob.id, 'entryId');
  if (blob.vaultId !== ctx.vaultId) {
    throw new Error('Entry belongs to a different vault epoch');
  }

  let iv: Uint8Array<ArrayBuffer>;
  let ciphertext: Uint8Array<ArrayBuffer>;
  try {
    iv = base64ToBytes(blob.iv);
    ciphertext = base64ToBytes(blob.ciphertext);
  } catch {
    throw new Error('Corrupted entry ciphertext encoding');
  }
  if (iv.byteLength !== 12) {
    throw new Error('Invalid ciphertext IV');
  }

  const plainBuf = await getCrypto().subtle.decrypt(
    {
      name: 'AES-GCM',
      iv,
      additionalData: buildEntryAad(ctx.userId, ctx.vaultId, blob.id, blob.version),
    },
    key,
    ciphertext
  );

  const plainBytes = new Uint8Array(plainBuf);
  try {
    const raw = JSON.parse(new TextDecoder().decode(plainBytes)) as Record<string, unknown>;
    const category =
      typeof raw.category === 'string' && ALLOWED_CATEGORIES.has(raw.category as PasswordCategory)
        ? (raw.category as PasswordCategory)
        : 'other';

    return {
      title: typeof raw.title === 'string' ? raw.title : 'Untitled Account',
      website: typeof raw.website === 'string' ? raw.website : '',
      username: typeof raw.username === 'string' ? raw.username : '',
      password: typeof raw.password === 'string' ? raw.password : '',
      notes: typeof raw.notes === 'string' ? raw.notes : '',
      category,
    };
  } finally {
    plainBytes.fill(0);
  }
}

/**
 * Unbiased cryptographically secure random integer in [0, maxExclusive).
 */
function secureRandomIndex(maxExclusive: number): number {
  const cryptoApi = getCrypto();
  const limit = Math.floor(0x1_0000_0000 / maxExclusive) * maxExclusive;
  const buf = new Uint32Array(1);
  let val = 0;
  do {
    cryptoApi.getRandomValues(buf);
    val = buf[0]!;
  } while (val >= limit);
  return val % maxExclusive;
}

export interface PasswordGeneratorOptions {
  length: number;
  uppercase: boolean;
  lowercase: boolean;
  numbers: boolean;
  symbols: boolean;
}

/**
 * Generates a cryptographically strong password using Web Crypto rejection sampling
 * and unbiased Fisher-Yates shuffling.
 */
export function generateStrongPassword(opts: PasswordGeneratorOptions): string {
  const safeInputLen = Number.isFinite(opts.length) ? Math.floor(opts.length) : 20;
  const length = Math.max(8, Math.min(64, safeInputLen));
  const pools: string[] = [];
  if (opts.uppercase) pools.push('ABCDEFGHJKLMNPQRSTUVWXYZ');
  if (opts.lowercase) pools.push('abcdefghijkmnopqrstuvwxyz');
  if (opts.numbers) pools.push('23456789');
  if (opts.symbols) pools.push('!@#$%^&*()-_=+[]{}?');
  if (pools.length === 0) {
    pools.push('abcdefghijkmnopqrstuvwxyz', 'ABCDEFGHJKLMNPQRSTUVWXYZ', '23456789');
  }

  const allChars = pools.join('');
  const chars: string[] = [];

  // Guarantee at least one character from each enabled pool
  for (const pool of pools) {
    if (chars.length < length) {
      chars.push(pool[secureRandomIndex(pool.length)]!);
    }
  }

  while (chars.length < length) {
    chars.push(allChars[secureRandomIndex(allChars.length)]!);
  }

  // Unbiased Fisher-Yates shuffle
  for (let i = chars.length - 1; i > 0; i -= 1) {
    const j = secureRandomIndex(i + 1);
    const tmp = chars[i]!;
    chars[i] = chars[j]!;
    chars[j] = tmp;
  }

  return chars.join('');
}

export function evaluatePasswordStrength(pw: string): {
  score: 0 | 1 | 2 | 3 | 4;
  label: 'Weak' | 'Fair' | 'Good' | 'Strong' | 'Excellent';
} {
  if (!pw) return { score: 0, label: 'Weak' };
  let points = 0;
  if (pw.length >= 10) points += 1;
  if (pw.length >= 14) points += 1;
  if (/[a-z]/.test(pw) && /[A-Z]/.test(pw)) points += 1;
  if (/\d/.test(pw)) points += 1;
  if (/[^A-Za-z0-9]/.test(pw)) points += 1;

  if (pw.length < 8) return { score: 0, label: 'Weak' };
  if (points <= 1) return { score: 1, label: 'Fair' };
  if (points === 2) return { score: 2, label: 'Good' };
  if (points === 3 || points === 4) return { score: 3, label: 'Strong' };
  return { score: 4, label: 'Excellent' };
}

/**
 * Strictly validates an external website link to http(s) only, blocking javascript:/data:,
 * embedded URL userinfo spoofing (user@host), and degenerate hostnames like "." or "..".
 */
export function sanitizeExternalHttpUrl(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 300) return null;
  if (/[\s\u0000-\u001f]/.test(trimmed)) return null;

  // Reject explicit non-http(s) schemes immediately
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed) && !/^https?:\/\//i.test(trimmed)) {
    return null;
  }

  const candidate = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
  try {
    const parsed = new URL(candidate);
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') return null;
    if (parsed.username || parsed.password) return null;
    const host = parsed.hostname;
    if (!host || !host.includes('.') || host.startsWith('.') || host.endsWith('.')) {
      return null;
    }
    const labels = host.split('.');
    if (labels.some((l) => l.length === 0) || !/[a-z0-9]/i.test(host)) {
      return null;
    }
    return parsed.toString();
  } catch {
    return null;
  }
}
