/**
 * Zero-Knowledge Client-Side Cryptography for MediaVault Password Manager.
 * Uses native Web Crypto API (PBKDF2-HMAC-SHA256 + HKDF-SHA256 + AES-256-GCM) with non-extractable runtime keys.
 *
 * - Version 1 (legacy): Direct Master Passphrase -> Vault Key.
 * - Version 2 (current): Envelope Encryption with a random 256-bit Vault DEK wrapped under BOTH:
 *     1. Master Passphrase KEK (`masterWrappedDek`)
 *     2. Split-Custody Recovery KEK (`recoveryWrappedDek`) combining the user's personal Recovery Answer
 *        (e.g., "favorite person") with a server-gated Recovery Pepper protected behind optional
 *        Microsoft Authenticator TOTP + 5-try/15m Redis lockout + recent Google re-auth.
 *
 * Plaintext passwords, usernames, websites, notes, Master Passphrases, and Recovery Answers
 * NEVER leave the user's browser.
 */

export const VAULT_CRYPTO_VERSION = 1;
export const VAULT_CRYPTO_VERSION_V2 = 2;
export const DEFAULT_KDF_ITERATIONS = 600_000;
export const MIN_KDF_ITERATIONS = 310_000;
export const MAX_KDF_ITERATIONS = 2_000_000;
export const MIN_MASTER_PASSPHRASE_LENGTH = 10;
export const MIN_RECOVERY_ANSWER_LENGTH = 2;
export const MAX_ACCOUNTS_PER_ENTRY = 10;
export const MAX_ACCOUNT_LABEL_LENGTH = 40;
export const MAX_ACCOUNT_NOTES_LENGTH = 300;
// Leaves room for AES-GCM 16-byte tag so base64 ciphertext stays safely below the 16,384-char server cap
export const MAX_ENTRY_PLAINTEXT_BYTES = 11_500;

const VERIFIER_SENTINEL_V1 = 'MEDIAVAULT_PASSWORD_VAULT_V1_OK';
const VERIFIER_SENTINEL_V2 = 'MEDIAVAULT_PASSWORD_VAULT_V2_OK';
const UUID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const CANONICAL_BASE64_PATTERN =
  /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}[AEIMQUYcgkosw048]=|[A-Za-z0-9+/][AQgw]==)?$/;

export type PasswordCategory = 'social' | 'email' | 'finance' | 'work' | 'other';

export interface VaultAccountCredential {
  id: string;
  label: string;
  username: string;
  password: string;
  notes: string;
}

export interface PasswordEntryPayload {
  title: string;
  website: string;
  username: string;
  password: string;
  notes: string;
  category: PasswordCategory;
  accounts?: VaultAccountCredential[];
}

export interface SerializedVaultConfig {
  vaultId: string;
  kdfSalt: string;
  kdfIterations: number;
  verifierIv: string;
  verifierCiphertext: string;
  masterWrappedDek?: string | null;
  masterWrappedDekIv?: string | null;
  recoverable?: boolean;
  recoveryQuestion?: string | null;
  totpEnabled?: boolean;
  version: number;
}

export interface SerializedVaultSetupV2 {
  vaultId: string;
  kdfSalt: string;
  kdfIterations: number;
  verifierIv: string;
  verifierCiphertext: string;
  masterWrappedDek: string;
  masterWrappedDekIv: string;
  dekProof: string;
  enableQuestion: boolean;
  recoveryQuestion?: string;
  recoverySalt?: string;
  recoveryIterations?: number;
  proofHash?: string;
  recoveryWrappedDek?: string;
  recoveryWrappedDekIv?: string;
  totpWrappedDek?: string;
  totpWrappedDekIv?: string;
  version: 2;
}

export interface MasterEnvelopeRotationV2 {
  kdfSalt: string;
  kdfIterations: number;
  verifierIv: string;
  verifierCiphertext: string;
  masterWrappedDek: string;
  masterWrappedDekIv: string;
  dekProof: string;
}

export interface RecoveryEnvelopeUpdateV2 {
  dekProof: string;
  enableQuestion: boolean;
  recoveryQuestion?: string;
  recoverySalt?: string;
  recoveryIterations?: number;
  proofHash?: string;
  recoveryWrappedDek?: string;
  recoveryWrappedDekIv?: string;
  totpWrappedDek?: string;
  totpWrappedDekIv?: string;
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
    try {
      const out = new Uint8Array(new ArrayBuffer(buf.length));
      out.set(buf);
      return out;
    } finally {
      buf.fill(0);
    }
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
  try {
    const out = new Uint8Array(new ArrayBuffer(encoded.byteLength));
    out.set(encoded);
    return out;
  } finally {
    encoded.fill(0);
  }
}

function concatBytes(
  a: Uint8Array<ArrayBuffer>,
  b: Uint8Array<ArrayBuffer>
): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(new ArrayBuffer(a.byteLength + b.byteLength));
  out.set(a, 0);
  out.set(b, a.byteLength);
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

function buildDekWrapAad(
  slot: 'master' | 'recovery' | 'totp',
  userId: string,
  vaultId: string
): Uint8Array<ArrayBuffer> {
  return utf8Bytes(`mediavault:pw-dek-${slot}:v2:${userId}:${vaultId}`);
}

async function sha256Tagged(
  tag: string,
  payload: Uint8Array<ArrayBuffer>
): Promise<Uint8Array<ArrayBuffer>> {
  const tagBytes = utf8Bytes(tag);
  const combined = concatBytes(tagBytes, payload);
  try {
    const digest = await getCrypto().subtle.digest('SHA-256', combined);
    const digestView = new Uint8Array(digest);
    try {
      const out = new Uint8Array(new ArrayBuffer(digestView.byteLength));
      out.set(digestView);
      return out;
    } finally {
      digestView.fill(0);
    }
  } finally {
    tagBytes.fill(0);
    combined.fill(0);
  }
}

async function computeDekProof(
  rawDek: Uint8Array<ArrayBuffer>,
  userId: string,
  vaultId: string
): Promise<string> {
  const proofBytes = await sha256Tagged(`mediavault:dek-commit:v2:${userId}:${vaultId}:`, rawDek);
  try {
    return bytesToBase64(proofBytes);
  } finally {
    proofBytes.fill(0);
  }
}

async function importNonExtractableDek(rawDek: Uint8Array<ArrayBuffer>): Promise<CryptoKey> {
  if (rawDek.byteLength !== 32) {
    throw new Error('Invalid vault DEK length');
  }
  return getCrypto().subtle.importKey('raw', rawDek, { name: 'AES-GCM', length: 256 }, false, [
    'encrypt',
    'decrypt',
  ]);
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
 * Normalizes a recovery answer with Unicode NFC normalization so accented/non-ASCII names
 * (e.g. "María" on macOS NFD vs Windows NFC) produce identical keys across devices.
 */
export function normalizeRecoveryAnswer(raw: string): string {
  return raw.normalize('NFC').trim().replace(/\s+/g, ' ').toLowerCase();
}

/**
 * Derives two independent domain-separated secrets from the user's Recovery Answer:
 *  - `proofHash`: sent to the server to verify against its server-keyed HMAC (zero plaintext sent)
 *  - `clientWrapSecret`: stays strictly in browser RAM; combined with server `recoveryPepper` to unwrap DEK
 */
export async function deriveRecoveryMaterial(
  rawAnswer: string,
  salt: Uint8Array<ArrayBuffer>,
  iterations: number = DEFAULT_KDF_ITERATIONS
): Promise<{
  proofHash: string;
  clientWrapSecret: Uint8Array<ArrayBuffer>;
}> {
  const normalized = normalizeRecoveryAnswer(rawAnswer);
  if (normalized.length < MIN_RECOVERY_ANSWER_LENGTH || normalized.length > 200) {
    throw new Error(
      `Recovery answer must be between ${MIN_RECOVERY_ANSWER_LENGTH} and 200 characters`
    );
  }
  if (
    !Number.isInteger(iterations) ||
    iterations < MIN_KDF_ITERATIONS ||
    iterations > MAX_KDF_ITERATIONS
  ) {
    throw new Error('Unsafe KDF iteration count');
  }
  if (salt.byteLength < 16 || salt.byteLength > 32) {
    throw new Error('Invalid recovery salt length');
  }

  const cryptoApi = getCrypto();
  const answerBytes = utf8Bytes(normalized);
  let derivedBits: Uint8Array<ArrayBuffer> | null = null;
  try {
    const baseKey = await cryptoApi.subtle.importKey('raw', answerBytes, 'PBKDF2', false, [
      'deriveBits',
    ]);
    const buf = await cryptoApi.subtle.deriveBits(
      {
        name: 'PBKDF2',
        salt,
        iterations,
        hash: 'SHA-256',
      },
      baseKey,
      512
    );
    const bufView = new Uint8Array(buf);
    derivedBits = new Uint8Array(new ArrayBuffer(bufView.byteLength));
    derivedBits.set(bufView);
    bufView.fill(0);

    const leftHalf = new Uint8Array(new ArrayBuffer(32));
    leftHalf.set(derivedBits.subarray(0, 32));
    const rightHalf = new Uint8Array(new ArrayBuffer(32));
    rightHalf.set(derivedBits.subarray(32, 64));

    try {
      const proofBytes = await sha256Tagged('mediavault:pw-rec-proof:v2:', leftHalf);
      const clientWrapSecret = await sha256Tagged('mediavault:pw-rec-wrap:v2:', rightHalf);
      const proofHash = bytesToBase64(proofBytes);
      proofBytes.fill(0);
      return { proofHash, clientWrapSecret };
    } finally {
      leftHalf.fill(0);
      rightHalf.fill(0);
    }
  } finally {
    answerBytes.fill(0);
    derivedBits?.fill(0);
  }
}

/**
 * Combines the browser-only `clientWrapSecret` and server-gated `recoveryPepper` via HKDF-SHA256
 * to derive the non-extractable AES-256-GCM Recovery KEK that wraps/unwraps the Vault DEK.
 */
async function deriveRecoveryKek(
  clientWrapSecret: Uint8Array<ArrayBuffer>,
  recoveryPepperBase64: string,
  userId: string,
  vaultId: string
): Promise<CryptoKey> {
  const pepperBytes = base64ToBytes(recoveryPepperBase64);
  if (pepperBytes.byteLength !== 32) {
    pepperBytes.fill(0);
    throw new Error('Invalid server recovery pepper');
  }
  const ikm = concatBytes(clientWrapSecret, pepperBytes);
  try {
    const hkdfKey = await getCrypto().subtle.importKey('raw', ikm, 'HKDF', false, ['deriveKey']);
    return await getCrypto().subtle.deriveKey(
      {
        name: 'HKDF',
        hash: 'SHA-256',
        salt: utf8Bytes(`mediavault:pw-rec-hkdf:v2:${userId}`),
        info: utf8Bytes(`vault:${vaultId}`),
      },
      hkdfKey,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    );
  } finally {
    pepperBytes.fill(0);
    ikm.fill(0);
  }
}

/**
 * Derives a non-extractable AES-256-GCM KEK from the server-gated `totpWrapKey` via HKDF-SHA256
 * for standalone Microsoft Authenticator recovery (independent of the Recovery Question).
 */
async function deriveTotpRecoveryKek(
  totpWrapKeyBase64: string,
  userId: string,
  vaultId: string
): Promise<CryptoKey> {
  const wrapKeyBytes = base64ToBytes(totpWrapKeyBase64);
  if (wrapKeyBytes.byteLength !== 32) {
    wrapKeyBytes.fill(0);
    throw new Error('Invalid server authenticator wrap key');
  }
  try {
    const hkdfKey = await getCrypto().subtle.importKey('raw', wrapKeyBytes, 'HKDF', false, [
      'deriveKey',
    ]);
    return await getCrypto().subtle.deriveKey(
      {
        name: 'HKDF',
        hash: 'SHA-256',
        salt: utf8Bytes(`mediavault:pw-totp-hkdf:v2:${userId}`),
        info: utf8Bytes(`vault:${vaultId}`),
      },
      hkdfKey,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    );
  } finally {
    wrapKeyBytes.fill(0);
  }
}

async function createVerifierV2(
  dek: CryptoKey,
  userId: string,
  vaultId: string
): Promise<{ verifierIv: string; verifierCiphertext: string }> {
  const verifierIv = randomBytes(12);
  const plaintext = utf8Bytes(
    JSON.stringify({
      check: VERIFIER_SENTINEL_V2,
      uid: userId,
      vaultId,
      version: VAULT_CRYPTO_VERSION_V2,
    })
  );
  try {
    const ciphertextBuf = await getCrypto().subtle.encrypt(
      {
        name: 'AES-GCM',
        iv: verifierIv,
        additionalData: buildVerifierAad(userId, vaultId, VAULT_CRYPTO_VERSION_V2),
      },
      dek,
      plaintext
    );
    return {
      verifierIv: bytesToBase64(verifierIv),
      verifierCiphertext: bytesToBase64(new Uint8Array(ciphertextBuf)),
    };
  } finally {
    plaintext.fill(0);
  }
}

async function verifySentinelV2(
  dek: CryptoKey,
  userId: string,
  vaultId: string,
  verifierIvB64: string,
  verifierCiphertextB64: string
): Promise<void> {
  const iv = base64ToBytes(verifierIvB64);
  const ciphertext = base64ToBytes(verifierCiphertextB64);
  if (iv.byteLength !== 12) {
    throw new Error('Corrupted vault verifier parameters');
  }
  const plainBuf = await getCrypto().subtle.decrypt(
    {
      name: 'AES-GCM',
      iv,
      additionalData: buildVerifierAad(userId, vaultId, VAULT_CRYPTO_VERSION_V2),
    },
    dek,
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
      parsed.check !== VERIFIER_SENTINEL_V2 ||
      parsed.uid !== userId ||
      parsed.vaultId !== vaultId ||
      parsed.version !== VAULT_CRYPTO_VERSION_V2
    ) {
      throw new Error('Invalid vault verifier');
    }
  } finally {
    plainBytes.fill(0);
  }
}

async function wrapRawDek(
  kek: CryptoKey,
  rawDek: Uint8Array<ArrayBuffer>,
  slot: 'master' | 'recovery' | 'totp',
  userId: string,
  vaultId: string
): Promise<{ wrapped: string; iv: string }> {
  const iv = randomBytes(12);
  const ct = await getCrypto().subtle.encrypt(
    {
      name: 'AES-GCM',
      iv,
      additionalData: buildDekWrapAad(slot, userId, vaultId),
    },
    kek,
    rawDek
  );
  return {
    wrapped: bytesToBase64(new Uint8Array(ct)),
    iv: bytesToBase64(iv),
  };
}

async function unwrapRawDek(
  kek: CryptoKey,
  wrappedB64: string,
  ivB64: string,
  slot: 'master' | 'recovery' | 'totp',
  userId: string,
  vaultId: string
): Promise<Uint8Array<ArrayBuffer>> {
  const iv = base64ToBytes(ivB64);
  const wrapped = base64ToBytes(wrappedB64);
  if (iv.byteLength !== 12) {
    throw new Error('Corrupted DEK envelope IV');
  }
  const plainBuf = await getCrypto().subtle.decrypt(
    {
      name: 'AES-GCM',
      iv,
      additionalData: buildDekWrapAad(slot, userId, vaultId),
    },
    kek,
    wrapped
  );
  const plainView = new Uint8Array(plainBuf);
  try {
    const out = new Uint8Array(new ArrayBuffer(plainView.byteLength));
    out.set(plainView);
    if (out.byteLength !== 32) {
      out.fill(0);
      throw new Error('Corrupted unwrapped DEK');
    }
    return out;
  } finally {
    plainView.fill(0);
  }
}

/**
 * Initializes a v2 Envelope-Encrypted Password Vault:
 * generates a random 256-bit DEK and wraps it under the user's Master Passphrase PLUS
 * whichever independent recovery option(s) the user enabled:
 * - Personal Recovery Question (split-custody: answer + server pepper)
 * - Microsoft Authenticator (server-gated TOTP wrap key)
 * When both are enabled, EITHER option can independently reset the Master Passphrase.
 */
export async function initializeVaultV2(params: {
  passphrase: string;
  enableQuestion?: boolean;
  recoveryQuestion?: string;
  recoveryAnswer?: string;
  recoveryPepper?: string;
  enableTotp?: boolean;
  totpWrapKey?: string;
  userId: string;
  vaultId: string;
  iterations?: number;
}): Promise<{ key: CryptoKey; setup: SerializedVaultSetupV2 }> {
  assertValidUuid(params.vaultId, 'vaultId');
  const enableQuestion =
    params.enableQuestion ??
    Boolean(params.recoveryQuestion && params.recoveryAnswer && params.recoveryPepper);
  const enableTotp = Boolean(params.enableTotp);

  if (!enableQuestion && !enableTotp) {
    throw new Error(
      'Enable at least one recovery method (Recovery Question or Microsoft Authenticator)'
    );
  }

  let question = '';
  if (enableQuestion) {
    question = (params.recoveryQuestion ?? '').trim();
    if (question.length < 5 || question.length > 160) {
      throw new Error('Recovery question must be between 5 and 160 characters');
    }
    if (!params.recoveryAnswer || !params.recoveryPepper) {
      throw new Error('Recovery answer and server pepper are required for Recovery Question setup');
    }
  }
  if (enableTotp && !params.totpWrapKey) {
    throw new Error('Server authenticator wrap key is required for Microsoft Authenticator setup');
  }

  const iterations = params.iterations ?? DEFAULT_KDF_ITERATIONS;
  const masterSalt = randomBytes(16);
  const rawDek = randomBytes(32);

  let clientWrapSecret: Uint8Array<ArrayBuffer> | null = null;
  try {
    const masterKek = await deriveVaultKey(params.passphrase, masterSalt, iterations);
    const masterEnv = await wrapRawDek(masterKek, rawDek, 'master', params.userId, params.vaultId);

    let questionFields: Partial<SerializedVaultSetupV2> = {};
    if (enableQuestion) {
      const recoverySalt = randomBytes(16);
      const recMaterial = await deriveRecoveryMaterial(
        params.recoveryAnswer!,
        recoverySalt,
        iterations
      );
      clientWrapSecret = recMaterial.clientWrapSecret;

      const recoveryKek = await deriveRecoveryKek(
        clientWrapSecret,
        params.recoveryPepper!,
        params.userId,
        params.vaultId
      );
      const recoveryEnv = await wrapRawDek(
        recoveryKek,
        rawDek,
        'recovery',
        params.userId,
        params.vaultId
      );
      questionFields = {
        recoveryQuestion: question,
        recoverySalt: bytesToBase64(recoverySalt),
        recoveryIterations: iterations,
        proofHash: recMaterial.proofHash,
        recoveryWrappedDek: recoveryEnv.wrapped,
        recoveryWrappedDekIv: recoveryEnv.iv,
      };
    }

    let totpFields: Partial<SerializedVaultSetupV2> = {};
    if (enableTotp && params.totpWrapKey) {
      const totpKek = await deriveTotpRecoveryKek(
        params.totpWrapKey,
        params.userId,
        params.vaultId
      );
      const totpEnv = await wrapRawDek(totpKek, rawDek, 'totp', params.userId, params.vaultId);
      totpFields = {
        totpWrappedDek: totpEnv.wrapped,
        totpWrappedDekIv: totpEnv.iv,
      };
    }

    const dek = await importNonExtractableDek(rawDek);
    const verifier = await createVerifierV2(dek, params.userId, params.vaultId);
    const dekProof = await computeDekProof(rawDek, params.userId, params.vaultId);

    return {
      key: dek,
      setup: {
        vaultId: params.vaultId,
        kdfSalt: bytesToBase64(masterSalt),
        kdfIterations: iterations,
        verifierIv: verifier.verifierIv,
        verifierCiphertext: verifier.verifierCiphertext,
        masterWrappedDek: masterEnv.wrapped,
        masterWrappedDekIv: masterEnv.iv,
        dekProof,
        enableQuestion,
        ...questionFields,
        ...totpFields,
        version: VAULT_CRYPTO_VERSION_V2,
      },
    };
  } finally {
    rawDek.fill(0);
    clientWrapSecret?.fill(0);
  }
}

/**
 * Unlocks a v1 OR v2 Password Vault using the user's Master Passphrase.
 * Returns a strictly non-extractable runtime AES-256-GCM CryptoKey.
 */
export async function unlockVaultCrypto(
  passphrase: string,
  userId: string,
  config: SerializedVaultConfig
): Promise<CryptoKey> {
  if (config.version !== VAULT_CRYPTO_VERSION && config.version !== VAULT_CRYPTO_VERSION_V2) {
    throw new Error('Unsupported password vault encryption version');
  }
  assertValidUuid(config.vaultId, 'vaultId');

  let salt: Uint8Array<ArrayBuffer>;
  try {
    salt = base64ToBytes(config.kdfSalt);
  } catch {
    throw new Error('Corrupted vault parameters');
  }

  const derivedKey = await deriveVaultKey(passphrase, salt, config.kdfIterations);

  if (config.version === VAULT_CRYPTO_VERSION_V2) {
    if (!config.masterWrappedDek || !config.masterWrappedDekIv) {
      throw new Error('Corrupted v2 vault envelope');
    }
    let rawDek: Uint8Array<ArrayBuffer> | null = null;
    try {
      rawDek = await unwrapRawDek(
        derivedKey,
        config.masterWrappedDek,
        config.masterWrappedDekIv,
        'master',
        userId,
        config.vaultId
      );
      const dek = await importNonExtractableDek(rawDek);
      await verifySentinelV2(
        dek,
        userId,
        config.vaultId,
        config.verifierIv,
        config.verifierCiphertext
      );
      return dek;
    } catch {
      throw new Error('Incorrect master passphrase');
    } finally {
      rawDek?.fill(0);
    }
  }

  // Legacy v1 direct-key unlock
  let iv: Uint8Array<ArrayBuffer>;
  let ciphertext: Uint8Array<ArrayBuffer>;
  try {
    iv = base64ToBytes(config.verifierIv);
    ciphertext = base64ToBytes(config.verifierCiphertext);
  } catch {
    throw new Error('Corrupted vault verifier parameters');
  }
  if (iv.byteLength !== 12) {
    throw new Error('Corrupted vault verifier parameters');
  }

  try {
    const plainBuf = await getCrypto().subtle.decrypt(
      {
        name: 'AES-GCM',
        iv,
        additionalData: buildVerifierAad(userId, config.vaultId, VAULT_CRYPTO_VERSION),
      },
      derivedKey,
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
        parsed.check !== VERIFIER_SENTINEL_V1 ||
        parsed.uid !== userId ||
        parsed.vaultId !== config.vaultId ||
        parsed.version !== VAULT_CRYPTO_VERSION
      ) {
        throw new Error('Invalid passphrase');
      }
      return derivedKey;
    } finally {
      plainBytes.fill(0);
    }
  } catch {
    throw new Error('Incorrect master passphrase');
  }
}

/**
 * Non-Destructive Master Passphrase Reset (v2):
 * Unwraps the exact existing Vault DEK using (clientWrapSecret + server recoveryPepper),
 * then wraps that exact DEK under the user's NEW Master Passphrase — keeping all saved passwords intact!
 */
export async function recoverAndRewrapVaultV2(params: {
  clientWrapSecret: Uint8Array<ArrayBuffer>;
  recoveryPepper: string;
  recoveryWrappedDek: string;
  recoveryWrappedDekIv: string;
  newPassphrase: string;
  userId: string;
  vaultId: string;
  iterations?: number;
}): Promise<{ key: CryptoKey; masterEnvelope: MasterEnvelopeRotationV2 }> {
  assertValidUuid(params.vaultId, 'vaultId');
  const iterations = params.iterations ?? DEFAULT_KDF_ITERATIONS;
  const newMasterSalt = randomBytes(16);

  let rawDek: Uint8Array<ArrayBuffer> | null = null;
  try {
    const recoveryKek = await deriveRecoveryKek(
      params.clientWrapSecret,
      params.recoveryPepper,
      params.userId,
      params.vaultId
    );
    rawDek = await unwrapRawDek(
      recoveryKek,
      params.recoveryWrappedDek,
      params.recoveryWrappedDekIv,
      'recovery',
      params.userId,
      params.vaultId
    );

    const newMasterKek = await deriveVaultKey(params.newPassphrase, newMasterSalt, iterations);
    const newMasterEnv = await wrapRawDek(
      newMasterKek,
      rawDek,
      'master',
      params.userId,
      params.vaultId
    );
    const dek = await importNonExtractableDek(rawDek);
    const verifier = await createVerifierV2(dek, params.userId, params.vaultId);
    const dekProof = await computeDekProof(rawDek, params.userId, params.vaultId);

    return {
      key: dek,
      masterEnvelope: {
        kdfSalt: bytesToBase64(newMasterSalt),
        kdfIterations: iterations,
        verifierIv: verifier.verifierIv,
        verifierCiphertext: verifier.verifierCiphertext,
        masterWrappedDek: newMasterEnv.wrapped,
        masterWrappedDekIv: newMasterEnv.iv,
        dekProof,
      },
    };
  } finally {
    rawDek?.fill(0);
  }
}

/**
 * Non-Destructive Master Passphrase Reset via standalone Microsoft Authenticator (v2):
 * Unwraps the exact existing Vault DEK using the server-gated `totpWrapKey` released ONLY
 * after verifying the user's live 6-digit Microsoft Authenticator TOTP code + Google re-auth,
 * then wraps that exact DEK under the user's NEW Master Passphrase — keeping all saved passwords intact!
 */
export async function recoverWithTotpAndRewrapVaultV2(params: {
  totpWrapKey: string;
  totpWrappedDek: string;
  totpWrappedDekIv: string;
  newPassphrase: string;
  userId: string;
  vaultId: string;
  iterations?: number;
}): Promise<{ key: CryptoKey; masterEnvelope: MasterEnvelopeRotationV2 }> {
  assertValidUuid(params.vaultId, 'vaultId');
  const iterations = params.iterations ?? DEFAULT_KDF_ITERATIONS;
  const newMasterSalt = randomBytes(16);

  let rawDek: Uint8Array<ArrayBuffer> | null = null;
  try {
    const totpKek = await deriveTotpRecoveryKek(
      params.totpWrapKey,
      params.userId,
      params.vaultId
    );
    rawDek = await unwrapRawDek(
      totpKek,
      params.totpWrappedDek,
      params.totpWrappedDekIv,
      'totp',
      params.userId,
      params.vaultId
    );

    const newMasterKek = await deriveVaultKey(params.newPassphrase, newMasterSalt, iterations);
    const newMasterEnv = await wrapRawDek(
      newMasterKek,
      rawDek,
      'master',
      params.userId,
      params.vaultId
    );
    const dek = await importNonExtractableDek(rawDek);
    const verifier = await createVerifierV2(dek, params.userId, params.vaultId);
    const dekProof = await computeDekProof(rawDek, params.userId, params.vaultId);

    return {
      key: dek,
      masterEnvelope: {
        kdfSalt: bytesToBase64(newMasterSalt),
        kdfIterations: iterations,
        verifierIv: verifier.verifierIv,
        verifierCiphertext: verifier.verifierCiphertext,
        masterWrappedDek: newMasterEnv.wrapped,
        masterWrappedDekIv: newMasterEnv.iv,
        dekProof,
      },
    };
  } finally {
    rawDek?.fill(0);
  }
}

/**
 * Re-wraps the existing v2 Vault DEK under the chosen independent recovery option(s):
 * Personal Recovery Question, Microsoft Authenticator, or both.
 * Requires the user's current Master Passphrase so runtime DEK remains non-extractable.
 */
export async function rewrapRecoveryEnvelopeV2(params: {
  currentPassphrase: string;
  config: SerializedVaultConfig;
  enableQuestion?: boolean;
  newRecoveryQuestion?: string;
  newRecoveryAnswer?: string;
  newRecoveryPepper?: string;
  enableTotp?: boolean;
  newTotpWrapKey?: string;
  userId: string;
  iterations?: number;
}): Promise<RecoveryEnvelopeUpdateV2> {
  if (
    params.config.version !== VAULT_CRYPTO_VERSION_V2 ||
    !params.config.masterWrappedDek ||
    !params.config.masterWrappedDekIv
  ) {
    throw new Error('Vault must be v2 to update recovery settings');
  }
  assertValidUuid(params.config.vaultId, 'vaultId');

  const enableQuestion =
    params.enableQuestion ??
    Boolean(params.newRecoveryQuestion && params.newRecoveryAnswer && params.newRecoveryPepper);
  const enableTotp = Boolean(params.enableTotp);

  if (!enableQuestion && !enableTotp) {
    throw new Error(
      'Enable at least one recovery method (Recovery Question or Microsoft Authenticator)'
    );
  }

  let question = '';
  if (enableQuestion) {
    question = (params.newRecoveryQuestion ?? '').trim();
    if (question.length < 5 || question.length > 160) {
      throw new Error('Recovery question must be between 5 and 160 characters');
    }
    if (!params.newRecoveryAnswer || !params.newRecoveryPepper) {
      throw new Error('Recovery answer and server pepper are required');
    }
  }
  if (enableTotp && !params.newTotpWrapKey) {
    throw new Error('Server authenticator wrap key is required');
  }

  const iterations = params.iterations ?? DEFAULT_KDF_ITERATIONS;
  const masterSalt = base64ToBytes(params.config.kdfSalt);

  let rawDek: Uint8Array<ArrayBuffer> | null = null;
  let clientWrapSecret: Uint8Array<ArrayBuffer> | null = null;
  try {
    const masterKek = await deriveVaultKey(
      params.currentPassphrase,
      masterSalt,
      params.config.kdfIterations
    );
    try {
      rawDek = await unwrapRawDek(
        masterKek,
        params.config.masterWrappedDek,
        params.config.masterWrappedDekIv,
        'master',
        params.userId,
        params.config.vaultId
      );
    } catch {
      throw new Error('Incorrect current master passphrase');
    }

    let questionFields: Partial<RecoveryEnvelopeUpdateV2> = {};
    if (enableQuestion) {
      const recoverySalt = randomBytes(16);
      const recMaterial = await deriveRecoveryMaterial(
        params.newRecoveryAnswer!,
        recoverySalt,
        iterations
      );
      clientWrapSecret = recMaterial.clientWrapSecret;

      const recoveryKek = await deriveRecoveryKek(
        clientWrapSecret,
        params.newRecoveryPepper!,
        params.userId,
        params.config.vaultId
      );
      const recoveryEnv = await wrapRawDek(
        recoveryKek,
        rawDek,
        'recovery',
        params.userId,
        params.config.vaultId
      );
      questionFields = {
        recoveryQuestion: question,
        recoverySalt: bytesToBase64(recoverySalt),
        recoveryIterations: iterations,
        proofHash: recMaterial.proofHash,
        recoveryWrappedDek: recoveryEnv.wrapped,
        recoveryWrappedDekIv: recoveryEnv.iv,
      };
    }

    let totpFields: Partial<RecoveryEnvelopeUpdateV2> = {};
    if (enableTotp && params.newTotpWrapKey) {
      const totpKek = await deriveTotpRecoveryKek(
        params.newTotpWrapKey,
        params.userId,
        params.config.vaultId
      );
      const totpEnv = await wrapRawDek(
        totpKek,
        rawDek,
        'totp',
        params.userId,
        params.config.vaultId
      );
      totpFields = {
        totpWrappedDek: totpEnv.wrapped,
        totpWrappedDekIv: totpEnv.iv,
      };
    }

    const dekProof = await computeDekProof(rawDek, params.userId, params.config.vaultId);

    return {
      dekProof,
      enableQuestion,
      ...questionFields,
      ...totpFields,
    };
  } finally {
    rawDek?.fill(0);
    clientWrapSecret?.fill(0);
  }
}

/**
 * Legacy v1 initializer retained for backward-compatibility tests.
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
      check: VERIFIER_SENTINEL_V1,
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

const ALLOWED_CATEGORIES = new Set<PasswordCategory>([
  'social',
  'email',
  'finance',
  'work',
  'other',
]);

export function createVaultAccountId(): string {
  return generateUuid();
}

function sanitizeAccountId(rawId: unknown, seen: Set<string>, fallbackFactory: () => string): string {
  if (typeof rawId === 'string') {
    const trimmed = rawId.trim().slice(0, 64);
    if (trimmed.length > 0 && !seen.has(trimmed)) {
      seen.add(trimmed);
      return trimmed;
    }
  }
  let candidate = fallbackFactory();
  while (seen.has(candidate)) {
    candidate = generateUuid();
  }
  seen.add(candidate);
  return candidate;
}

export function getEntryAccounts(
  payload: Pick<PasswordEntryPayload, 'username' | 'password' | 'accounts'>
): VaultAccountCredential[] {
  if (Array.isArray(payload.accounts) && payload.accounts.length > 0) {
    const seen = new Set<string>();
    const normalized: VaultAccountCredential[] = [];
    for (let i = 0; i < Math.min(payload.accounts.length, MAX_ACCOUNTS_PER_ENTRY); i += 1) {
      const acc = payload.accounts[i];
      if (!acc || typeof acc !== 'object') continue;
      const id = sanitizeAccountId(acc.id, seen, () => `acct-${i + 1}`);
      normalized.push({
        id,
        label: typeof acc.label === 'string' ? acc.label.trim().slice(0, MAX_ACCOUNT_LABEL_LENGTH) : '',
        username: typeof acc.username === 'string' ? acc.username.trim().slice(0, 200) : '',
        password: typeof acc.password === 'string' ? acc.password.slice(0, 512) : '',
        notes: typeof acc.notes === 'string' ? acc.notes.trim().slice(0, MAX_ACCOUNT_NOTES_LENGTH) : '',
      });
    }
    if (normalized.length > 0) {
      return normalized;
    }
  }

  return [
    {
      id: 'primary',
      label: '',
      username: typeof payload.username === 'string' ? payload.username.trim().slice(0, 200) : '',
      password: typeof payload.password === 'string' ? payload.password.slice(0, 512) : '',
      notes: '',
    },
  ];
}

/**
 * Encrypts a password entry payload client-side with a fresh random 96-bit AES-GCM IV
 * and AAD bound to (userId, vaultId, entryId, version).
 * Supports 1..MAX_ACCOUNTS_PER_ENTRY accounts inside a single service card while keeping
 * top-level `username`/`password` synced to `accounts[0]` for full backward compatibility.
 */
export async function encryptPasswordEntry(
  key: CryptoKey,
  ctx: { userId: string; vaultId: string; entryId?: string; version?: 1 | 2 },
  payload: PasswordEntryPayload
): Promise<EncryptedBlob> {
  assertValidUuid(ctx.vaultId, 'vaultId');
  const entryId = ctx.entryId ?? generateUuid();
  assertValidUuid(entryId, 'entryId');
  const version = ctx.version ?? VAULT_CRYPTO_VERSION_V2;

  if (Array.isArray(payload.accounts) && payload.accounts.length > MAX_ACCOUNTS_PER_ENTRY) {
    throw new Error(`A single service card can hold at most ${MAX_ACCOUNTS_PER_ENTRY} accounts.`);
  }

  const seenIds = new Set<string>();
  const rawAccounts =
    Array.isArray(payload.accounts) && payload.accounts.length > 0
      ? payload.accounts
      : [
          {
            id: 'primary',
            label: '',
            username: payload.username,
            password: payload.password,
            notes: '',
          },
        ];

  const sanitizedAccounts: VaultAccountCredential[] = [];
  for (const acc of rawAccounts) {
    if (!acc || typeof acc !== 'object') continue;
    sanitizedAccounts.push({
      id: sanitizeAccountId(acc.id, seenIds, () => generateUuid()),
      label: typeof acc.label === 'string' ? acc.label.trim().slice(0, MAX_ACCOUNT_LABEL_LENGTH) : '',
      username: typeof acc.username === 'string' ? acc.username.trim().slice(0, 200) : '',
      password: typeof acc.password === 'string' ? acc.password.slice(0, 512) : '',
      notes: typeof acc.notes === 'string' ? acc.notes.trim().slice(0, MAX_ACCOUNT_NOTES_LENGTH) : '',
    });
  }

  if (sanitizedAccounts.length === 0) {
    throw new Error('At least one account is required for a service card.');
  }

  const primary = sanitizedAccounts[0]!;
  const sanitizedPayload: PasswordEntryPayload = {
    title: payload.title.trim().slice(0, 120),
    website: payload.website.trim().slice(0, 300),
    username: primary.username,
    password: primary.password,
    notes: payload.notes.trim().slice(0, 2000),
    category: ALLOWED_CATEGORIES.has(payload.category) ? payload.category : 'other',
    accounts: sanitizedAccounts,
  };

  const iv = randomBytes(12);
  const plaintext = utf8Bytes(JSON.stringify(sanitizedPayload));
  try {
    if (plaintext.byteLength > MAX_ENTRY_PLAINTEXT_BYTES) {
      throw new Error(
        'This service card exceeds the encrypted size limit. Shorten notes or split accounts into another card.'
      );
    }

    const ciphertextBuf = await getCrypto().subtle.encrypt(
      {
        name: 'AES-GCM',
        iv,
        additionalData: buildEntryAad(ctx.userId, ctx.vaultId, entryId, version),
      },
      key,
      plaintext
    );

    return {
      id: entryId,
      vaultId: ctx.vaultId,
      iv: bytesToBase64(iv),
      ciphertext: bytesToBase64(new Uint8Array(ciphertextBuf)),
      version,
    };
  } finally {
    plaintext.fill(0);
  }
}

export async function decryptPasswordEntry(
  key: CryptoKey,
  ctx: { userId: string; vaultId: string },
  blob: { id: string; vaultId: string; iv: string; ciphertext: string; version: number }
): Promise<PasswordEntryPayload> {
  if (blob.version !== VAULT_CRYPTO_VERSION && blob.version !== VAULT_CRYPTO_VERSION_V2) {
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
    const parsed: unknown = JSON.parse(new TextDecoder().decode(plainBytes));
    const raw =
      typeof parsed === 'object' && parsed !== null && !Array.isArray(parsed)
        ? (parsed as Record<string, unknown>)
        : {};
    const category =
      typeof raw.category === 'string' && ALLOWED_CATEGORIES.has(raw.category as PasswordCategory)
        ? (raw.category as PasswordCategory)
        : 'other';

    const legacyUsername = typeof raw.username === 'string' ? raw.username.trim().slice(0, 200) : '';
    const legacyPassword = typeof raw.password === 'string' ? raw.password.slice(0, 512) : '';

    const seenIds = new Set<string>();
    const accounts: VaultAccountCredential[] = [];
    if (Array.isArray(raw.accounts)) {
      for (let i = 0; i < Math.min(raw.accounts.length, MAX_ACCOUNTS_PER_ENTRY); i += 1) {
        const entry: unknown = raw.accounts[i];
        if (!entry || typeof entry !== 'object' || Array.isArray(entry)) continue;
        const rec = entry as Record<string, unknown>;
        if (typeof rec.username !== 'string' && typeof rec.password !== 'string') continue;
        accounts.push({
          id: sanitizeAccountId(rec.id, seenIds, () => `acct-${i + 1}`),
          label:
            typeof rec.label === 'string'
              ? rec.label.trim().slice(0, MAX_ACCOUNT_LABEL_LENGTH)
              : '',
          username: typeof rec.username === 'string' ? rec.username.trim().slice(0, 200) : '',
          password: typeof rec.password === 'string' ? rec.password.slice(0, 512) : '',
          notes:
            typeof rec.notes === 'string'
              ? rec.notes.trim().slice(0, MAX_ACCOUNT_NOTES_LENGTH)
              : '',
        });
      }
    }

    if (accounts.length === 0) {
      accounts.push({
        id: 'primary',
        label: '',
        username: legacyUsername,
        password: legacyPassword,
        notes: '',
      });
    }

  const rawTitle = typeof raw.title === 'string' ? raw.title.trim().slice(0, 120) : '';
    const primary = accounts[0]!;
    return {
      title: rawTitle || 'Untitled Account',
      website: typeof raw.website === 'string' ? raw.website.trim().slice(0, 300) : '',
      username: primary.username,
      password: primary.password,
      notes: typeof raw.notes === 'string' ? raw.notes.trim().slice(0, 2000) : '',
      category,
      accounts,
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

  for (const pool of pools) {
    if (chars.length < length) {
      chars.push(pool[secureRandomIndex(pool.length)]!);
    }
  }

  while (chars.length < length) {
    chars.push(allChars[secureRandomIndex(allChars.length)]!);
  }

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
