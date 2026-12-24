import crypto from 'node:crypto';

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const TOTP_PERIOD_SECONDS = 30;
const TOTP_DIGITS = 6;
const HEX_64_PATTERN = /^[0-9a-fA-F]{64}$/;

type ServerSubkeyPurpose = 'totp' | 'pepper' | 'totp-wrap' | 'proof-mac' | 'dek-commit';

/**
 * Loads the 32-byte server-only VAULT_RECOVERY_SECRET.
 * Fails closed everywhere except explicit `development` and `test` environments.
 */
export function getVaultRecoveryMasterKey(): Buffer {
  const raw = process.env.VAULT_RECOVERY_SECRET?.trim();
  if (raw) {
    if (HEX_64_PATTERN.test(raw)) {
      return Buffer.from(raw, 'hex');
    }
    throw new Error('VAULT_RECOVERY_SECRET must be a 64-character hex string (32 random bytes)');
  }

  const env = process.env.NODE_ENV;
  if (env !== 'development' && env !== 'test') {
    throw new Error('VAULT_RECOVERY_SECRET environment variable is required outside dev/test');
  }

  // Deterministic dev/test fallback ONLY (strictly unreachable in production/staging/preview)
  return crypto
    .createHash('sha256')
    .update('mediavault-local-dev-only-recovery-key-do-not-use-in-prod')
    .digest();
}

/**
 * Derives a domain-separated 32-byte subkey via HKDF-SHA256 so AES-GCM encryption and
 * HMAC authentication never share raw key material across purposes.
 */
function deriveServerSubkey(purpose: ServerSubkeyPurpose): Buffer {
  const master = getVaultRecoveryMasterKey();
  try {
    const derived = crypto.hkdfSync(
      'sha256',
      master,
      Buffer.from('mediavault:vault-recovery:hkdf-salt:v2', 'utf8'),
      Buffer.from(`mediavault:subkey:${purpose}:v2`, 'utf8'),
      32
    );
    return Buffer.from(derived);
  } finally {
    master.fill(0);
  }
}

export function encodeBase32(bytes: Uint8Array): string {
  let bits = 0;
  let value = 0;
  let output = '';
  for (let i = 0; i < bytes.length; i += 1) {
    value = (value << 8) | bytes[i]!;
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31]!;
      bits -= 5;
    }
  }
  if (bits > 0) {
    output += BASE32_ALPHABET[(value << (5 - bits)) & 31]!;
  }
  return output;
}

export function decodeBase32(input: string): Buffer {
  const cleaned = input.toUpperCase().replace(/[\s=-]/g, '');
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (let i = 0; i < cleaned.length; i += 1) {
    const idx = BASE32_ALPHABET.indexOf(cleaned[i]!);
    if (idx === -1) {
      throw new Error('Invalid Base32 TOTP secret');
    }
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

/**
 * Generates a fresh 160-bit RFC 6238 TOTP secret compatible with Microsoft Authenticator,
 * Google Authenticator, and Apple Passwords.
 */
export function generateTotpSecret(): { rawBytes: Buffer; base32: string } {
  const rawBytes = crypto.randomBytes(20);
  return { rawBytes, base32: encodeBase32(rawBytes) };
}

/**
 * Generates a fresh 256-bit per-user recovery pepper (server custody share for Recovery Question).
 */
export function generateRecoveryPepper(): { rawBytes: Buffer; base64: string } {
  const rawBytes = crypto.randomBytes(32);
  return { rawBytes, base64: rawBytes.toString('base64') };
}

/**
 * Generates a fresh 256-bit server-gated wrap key for standalone Microsoft Authenticator recovery.
 * Encrypted at rest in Neon with the dedicated HKDF `'totp-wrap'` subkey from VAULT_RECOVERY_SECRET
 * so Neon alone never holds usable decryption material.
 */
export function generateTotpWrapKey(): { rawBytes: Buffer; base64: string } {
  const rawBytes = crypto.randomBytes(32);
  return { rawBytes, base64: rawBytes.toString('base64') };
}

export function buildOtpAuthUri(accountLabel: string, secretBase32: string): string {
  const safeLabel = accountLabel.trim().slice(0, 120) || 'user';
  const issuer = 'MediaVault';
  return `otpauth://totp/${issuer}:${encodeURIComponent(safeLabel)}?secret=${secretBase32}&issuer=${issuer}&algorithm=SHA1&digits=${TOTP_DIGITS}&period=${TOTP_PERIOD_SECONDS}`;
}

export function computeTotpCodeForStep(secretBytes: Uint8Array, step: number): string {
  const counterBuf = Buffer.alloc(8);
  counterBuf.writeBigUInt64BE(BigInt(step), 0);
  const hmac = crypto.createHmac('sha1', secretBytes).update(counterBuf).digest();
  const offset = hmac[hmac.length - 1]! & 0x0f;
  const binary =
    ((hmac[offset]! & 0x7f) << 24) |
    ((hmac[offset + 1]! & 0xff) << 16) |
    ((hmac[offset + 2]! & 0xff) << 8) |
    (hmac[offset + 3]! & 0xff);
  return String(binary % 1_000_000).padStart(TOTP_DIGITS, '0');
}

/**
 * Constant-time RFC 6238 TOTP verification across [-1, 0, +1] 30-second steps
 * with strict replay rejection (matched step must be strictly greater than lastUsedStep).
 */
export function verifyTotpCode(
  secretBytes: Uint8Array,
  rawCode: string,
  lastUsedStep: number | null,
  nowMs: number = Date.now()
): { valid: true; matchedStep: number } | { valid: false } {
  const code = rawCode.replace(/[\s-]+/g, '');
  if (!/^\d{6}$/.test(code)) {
    return { valid: false };
  }

  const currentStep = Math.floor(nowMs / 1000 / TOTP_PERIOD_SECONDS);
  const candidateBuf = Buffer.from(code, 'utf8');

  let matchedStep: number | null = null;
  for (const delta of [-1, 0, 1]) {
    const step = currentStep + delta;
    if (step < 0) continue;
    const expected = computeTotpCodeForStep(secretBytes, step);
    const expectedBuf = Buffer.from(expected, 'utf8');
    if (
      expectedBuf.length === candidateBuf.length &&
      crypto.timingSafeEqual(expectedBuf, candidateBuf)
    ) {
      matchedStep = step;
    }
  }

  if (matchedStep === null) {
    return { valid: false };
  }
  if (lastUsedStep !== null && matchedStep <= lastUsedStep) {
    return { valid: false };
  }
  return { valid: true, matchedStep };
}

/**
 * Encrypts a server-held secret (TOTP seed, recovery pepper, or TOTP wrap key) with an HKDF
 * domain-separated AES-256-GCM subkey and AAD bound to (userId, vaultId, purpose).
 */
export function encryptServerSecret(
  plaintext: Buffer,
  ctx: { userId: string; vaultId: string; purpose: 'totp' | 'pepper' | 'totp-wrap' }
): string {
  const key = deriveServerSubkey(ctx.purpose);
  try {
    const iv = crypto.randomBytes(12);
    const aad = Buffer.from(
      `mediavault:server-secret:v2:${ctx.purpose}:${ctx.userId}:${ctx.vaultId}`,
      'utf8'
    );
    const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
    cipher.setAAD(aad);
    const enc = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    const tag = cipher.getAuthTag();
    return Buffer.concat([iv, tag, enc]).toString('base64');
  } finally {
    key.fill(0);
  }
}

export function decryptServerSecret(
  encoded: string,
  ctx: { userId: string; vaultId: string; purpose: 'totp' | 'pepper' | 'totp-wrap' }
): Buffer {
  const key = deriveServerSubkey(ctx.purpose);
  try {
    const combined = Buffer.from(encoded, 'base64');
    if (combined.length < 12 + 16 + 1) {
      throw new Error('Corrupted encrypted server secret');
    }
    const iv = combined.subarray(0, 12);
    const tag = combined.subarray(12, 28);
    const ciphertext = combined.subarray(28);
    const aad = Buffer.from(
      `mediavault:server-secret:v2:${ctx.purpose}:${ctx.userId}:${ctx.vaultId}`,
      'utf8'
    );
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAAD(aad);
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  } finally {
    key.fill(0);
  }
}

/**
 * Server-keyed HMAC-SHA256 over client recovery proofHash using a dedicated HKDF subkey.
 */
export function computeRecoveryProofMac(
  proofHashBase64: string,
  ctx: { userId: string; vaultId: string }
): string {
  const key = deriveServerSubkey('proof-mac');
  try {
    return crypto
      .createHmac('sha256', key)
      .update(`mediavault:rec-proof-mac:v2:${ctx.userId}:${ctx.vaultId}:${proofHashBase64}`)
      .digest('base64');
  } finally {
    key.fill(0);
  }
}

export function verifyRecoveryProofMac(
  proofHashBase64: string,
  storedMacBase64: string,
  ctx: { userId: string; vaultId: string }
): boolean {
  const expected = Buffer.from(computeRecoveryProofMac(proofHashBase64, ctx), 'base64');
  const actual = Buffer.from(storedMacBase64, 'base64');
  if (expected.length !== actual.length || expected.length !== 32) {
    return false;
  }
  return crypto.timingSafeEqual(expected, actual);
}

/**
 * Server-keyed HMAC-SHA256 over the client's one-way DEK commitment (`dekProof`).
 * Proves the caller holds the genuine Vault DEK during recovery settings updates & master rotation
 * without ever revealing the raw DEK to the server.
 */
export function computeDekCommitmentMac(
  dekProofBase64: string,
  ctx: { userId: string; vaultId: string }
): string {
  const key = deriveServerSubkey('dek-commit');
  try {
    return crypto
      .createHmac('sha256', key)
      .update(`mediavault:dek-commit-mac:v2:${ctx.userId}:${ctx.vaultId}:${dekProofBase64}`)
      .digest('base64');
  } finally {
    key.fill(0);
  }
}

export function verifyDekCommitmentMac(
  dekProofBase64: string,
  storedMacBase64: string,
  ctx: { userId: string; vaultId: string }
): boolean {
  const expected = Buffer.from(computeDekCommitmentMac(dekProofBase64, ctx), 'base64');
  const actual = Buffer.from(storedMacBase64, 'base64');
  if (expected.length !== actual.length || expected.length !== 32) {
    return false;
  }
  return crypto.timingSafeEqual(expected, actual);
}
