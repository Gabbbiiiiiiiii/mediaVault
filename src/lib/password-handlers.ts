import crypto from 'node:crypto';
import type { NextRequest, NextResponse } from 'next/server';
import type { PasswordEntryRow, PasswordVaultConfig } from '@/db/schema';
import { AuthError, requireAuth, type AuthenticatedUser, type TokenVerifier } from './auth';
import { apiError, getTrustedClientIp, privateJson } from './http';
import {
  createPasswordRepo,
  EntryIdConflictError,
  EntryVersionConflictError,
  InvalidRecoveryVerificationError,
  InvalidTotpSetupError,
  InvalidVaultProofError,
  IvReuseError,
  PasswordLimitExceededError,
  PendingSetupExpiredError,
  RecoveryGrantInvalidError,
  VaultAlreadyConfiguredError,
  VaultEpochMismatchError,
  VaultNotConfiguredError,
  VaultNotRecoverableError,
  type PasswordRepository,
} from './password-repo';
import {
  checkRateLimit,
  rateLimitHeaders,
  type RateLimitResult,
  type RateLimitTier,
} from './rate-limit';
import {
  decodePasswordCursor,
  encodePasswordCursor,
  listPasswordsQuerySchema,
  passwordDeleteQuerySchema,
  passwordEntryCreateSchema,
  passwordEntryIdParamSchema,
  passwordEntryUpdateSchema,
  passwordRecoveryChallengeSchema,
  passwordRecoveryCompleteSchema,
  passwordRecoverySettingsSchema,
  passwordSetupInitSchema,
  passwordVaultResetSchema,
  passwordVaultSetupSchema,
  passwordVaultUpgradeV2Schema,
} from './validation';
import {
  buildOtpAuthUri,
  computeDekCommitmentMac,
  computeRecoveryProofMac,
  encryptServerSecret,
  generateRecoveryPepper,
  generateTotpSecret,
  generateTotpWrapKey,
} from './vault-recovery-server';

const MAX_RESET_BODY_BYTES = 512;
const MAX_SETUP_INIT_BODY_BYTES = 512;
const MAX_SETUP_BODY_BYTES = 8_192;
const MAX_RECOVERY_BODY_BYTES = 8_192;
const MAX_ENTRY_BODY_BYTES = 24_576;
const MAX_UPGRADE_BODY_BYTES = 3_145_728; // 3 MB (< 4.5 MB Vercel function body cap)
const RECENT_AUTH_MAX_AGE_SECONDS = 15 * 60; // 15 minutes
const PENDING_SETUP_TTL_MS = 15 * 60 * 1000; // 15 minutes
const RECOVERY_GRANT_TTL_MS = 5 * 60 * 1000; // 5 minutes

export interface PublicVaultConfig {
  vaultId: string;
  kdfSalt: string;
  kdfIterations: number;
  verifierIv: string;
  verifierCiphertext: string;
  masterWrappedDek: string | null;
  masterWrappedDekIv: string | null;
  recoverable: boolean;
  questionRecoveryAvailable: boolean;
  totpRecoveryAvailable: boolean;
  totpNeedsSync: boolean;
  recoveryQuestion: string | null;
  totpEnabled: boolean;
  version: number;
}

export interface PublicRecoveryMeta {
  configured: boolean;
  recoverable: boolean;
  questionRecoveryAvailable: boolean;
  totpRecoveryAvailable: boolean;
  totpNeedsSync: boolean;
  vaultId: string | null;
  recoveryQuestion: string | null;
  recoverySalt: string | null;
  recoveryIterations: number | null;
  totpEnabled: boolean;
}

export interface PublicEncryptedPasswordEntry {
  id: string;
  vaultId: string;
  iv: string;
  ciphertext: string;
  version: number;
  createdAt: string;
  updatedAt: string;
}

export interface PasswordHandlerDeps {
  verifyToken?: TokenVerifier;
  rateLimiter?: (tier: RateLimitTier, key: string) => Promise<RateLimitResult>;
  repo?: PasswordRepository;
  nowMs?: () => number;
}

function computeRecoveryCapabilities(row: PasswordVaultConfig) {
  const questionRecoveryAvailable =
    row.version >= 2 &&
    Boolean(
      row.recoveryQuestion &&
        row.recoverySalt &&
        row.recoveryIterations &&
        row.recoveryProofMac &&
        row.recoveryPepperEnc &&
        row.recoveryWrappedDek &&
        row.recoveryWrappedDekIv &&
        row.dekCommitmentMac
    );
  const totpRecoveryAvailable =
    row.version >= 2 &&
    Boolean(
      row.totpEnabled &&
        row.totpSecretEnc &&
        row.totpWrapKeyEnc &&
        row.totpWrappedDek &&
        row.totpWrappedDekIv &&
        row.dekCommitmentMac
    );
  const totpNeedsSync = Boolean(row.totpEnabled && !totpRecoveryAvailable);
  return {
    questionRecoveryAvailable,
    totpRecoveryAvailable,
    totpNeedsSync,
    recoverable: questionRecoveryAvailable || totpRecoveryAvailable,
  };
}

/**
 * Strips all server-gated recovery secrets (`dekCommitmentMac`, `recoveryProofMac`,
 * `recoveryPepperEnc`, `recoveryWrappedDek`, `totpSecretEnc`, `totpLastUsedStep`,
 * `totpWrapKeyEnc`, `totpWrappedDek`) from normal responses.
 */
function serializeConfig(row: PasswordVaultConfig): PublicVaultConfig {
  const caps = computeRecoveryCapabilities(row);

  return {
    vaultId: row.vaultId,
    kdfSalt: row.kdfSalt,
    kdfIterations: row.kdfIterations,
    verifierIv: row.verifierIv,
    verifierCiphertext: row.verifierCiphertext,
    masterWrappedDek: row.masterWrappedDek ?? null,
    masterWrappedDekIv: row.masterWrappedDekIv ?? null,
    recoverable: caps.recoverable,
    questionRecoveryAvailable: caps.questionRecoveryAvailable,
    totpRecoveryAvailable: caps.totpRecoveryAvailable,
    totpNeedsSync: caps.totpNeedsSync,
    recoveryQuestion: caps.questionRecoveryAvailable ? (row.recoveryQuestion ?? null) : null,
    totpEnabled: Boolean(row.totpEnabled),
    version: row.version,
  };
}

function serializeEntry(row: PasswordEntryRow): PublicEncryptedPasswordEntry {
  return {
    id: row.id,
    vaultId: row.vaultId,
    iv: row.iv,
    ciphertext: row.ciphertext,
    version: row.version,
    createdAt: row.createdAt.toISOString(),
    updatedAt: row.updatedAt.toISOString(),
  };
}

function handlePasswordError(err: unknown): NextResponse {
  if (err instanceof AuthError) {
    return apiError(err.status, err.code, err.message);
  }
  if (err instanceof VaultAlreadyConfiguredError) {
    return apiError(409, 'VAULT_ALREADY_CONFIGURED', err.message);
  }
  if (err instanceof VaultNotConfiguredError) {
    return apiError(409, 'VAULT_NOT_CONFIGURED', err.message);
  }
  if (err instanceof VaultNotRecoverableError) {
    return apiError(409, 'VAULT_NOT_RECOVERABLE', err.message);
  }
  if (err instanceof VaultEpochMismatchError) {
    return apiError(409, 'VAULT_EPOCH_MISMATCH', err.message);
  }
  if (err instanceof PendingSetupExpiredError) {
    return apiError(409, 'SETUP_SESSION_EXPIRED', err.message);
  }
  if (err instanceof InvalidTotpSetupError) {
    return apiError(422, 'INVALID_TOTP_CODE', err.message);
  }
  if (err instanceof InvalidRecoveryVerificationError) {
    return apiError(403, 'INVALID_RECOVERY_VERIFICATION', err.message);
  }
  if (err instanceof InvalidVaultProofError) {
    return apiError(403, 'INVALID_VAULT_PROOF', err.message);
  }
  if (err instanceof RecoveryGrantInvalidError) {
    return apiError(403, 'RECOVERY_GRANT_INVALID', err.message);
  }
  if (err instanceof EntryIdConflictError) {
    return apiError(409, 'ENTRY_ID_CONFLICT', err.message);
  }
  if (err instanceof EntryVersionConflictError) {
    return privateJson(
      {
        error: {
          code: 'ENTRY_VERSION_CONFLICT',
          message: err.message,
        },
        serverEntry: serializeEntry(err.serverEntry),
      },
      { status: 409 }
    );
  }
  if (err instanceof IvReuseError) {
    return apiError(409, 'IV_REUSE_REJECTED', err.message);
  }
  if (err instanceof PasswordLimitExceededError) {
    return apiError(413, 'PASSWORD_LIMIT_EXCEEDED', err.message);
  }
  console.error(
    '[MediaVault Password API Error]',
    err instanceof Error ? err.message : 'Unknown error'
  );
  return apiError(500, 'INTERNAL_ERROR', 'Something went wrong');
}

type JsonBodyResult =
  | { ok: true; data: unknown; empty: boolean }
  | { ok: false; tooLarge: boolean };

/**
 * Reads a JSON request body with a strict streaming byte cap so large payloads
 * are rejected before heap buffering or JSON.parse().
 */
async function readBoundedJsonBody(req: NextRequest, maxBytes: number): Promise<JsonBodyResult> {
  const contentLengthHeader = req.headers.get('content-length');
  if (contentLengthHeader) {
    const declared = Number(contentLengthHeader);
    if (Number.isFinite(declared) && declared > maxBytes) {
      return { ok: false, tooLarge: true };
    }
  }

  if (!req.body) {
    return { ok: true, data: undefined, empty: true };
  }

  const reader = req.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => undefined);
        return { ok: false, tooLarge: true };
      }
      chunks.push(value);
    }
  } catch {
    return { ok: false, tooLarge: false };
  }

  if (total === 0) {
    return { ok: true, data: undefined, empty: true };
  }

  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }

  try {
    const text = new TextDecoder('utf-8', { fatal: true }).decode(merged);
    return { ok: true, data: JSON.parse(text), empty: false };
  } catch {
    return { ok: false, tooLarge: false };
  }
}

function assertRecentInteractiveAuth(user: AuthenticatedUser, nowMs: number): NextResponse | null {
  const nowSec = Math.floor(nowMs / 1000);
  const authAgeSec =
    typeof user.authTime === 'number' ? nowSec - user.authTime : Number.POSITIVE_INFINITY;
  if (
    !Number.isFinite(authAgeSec) ||
    authAgeSec > RECENT_AUTH_MAX_AGE_SECONDS ||
    authAgeSec < -300
  ) {
    return apiError(
      403,
      'RECENT_AUTH_REQUIRED',
      'Please re-verify your Google account to continue this sensitive vault action.'
    );
  }
  return null;
}

type PasswordGateResult =
  | { ok: false; error: NextResponse }
  | { ok: true; user: AuthenticatedUser };

/**
 * Authenticates & enforces strict portal separation (blocks admin accounts) and rate limiting.
 * Always uses `passwordPreAuth` (120/min) for pre-auth IP throttling so unauthenticated callers
 * on shared NAT IPs cannot exhaust tight post-auth recovery/reset buckets.
 */
async function enforcePasswordGate(
  req: NextRequest,
  tier: 'passwordRead' | 'passwordMutate' | 'passwordReset' | 'passwordRecoveryComplete' | null,
  overrides?: Pick<PasswordHandlerDeps, 'verifyToken' | 'rateLimiter'>
): Promise<PasswordGateResult> {
  const rateLimiter = overrides?.rateLimiter ?? checkRateLimit;
  const ip = getTrustedClientIp(req);

  if (ip !== 'unknown' || process.env.NODE_ENV === 'production') {
    const preRl = await rateLimiter('passwordPreAuth', `ip:${ip}`);
    if (!preRl.allowed) {
      return {
        ok: false,
        error: apiError(
          429,
          'RATE_LIMITED',
          'Too many requests. Please slow down and try again.',
          rateLimitHeaders(preRl)
        ),
      };
    }
  }

  const user = await requireAuth(req, overrides?.verifyToken);

  if (tier !== null) {
    const rl = await rateLimiter(tier, user.uid);
    if (!rl.allowed) {
      return {
        ok: false,
        error: apiError(
          429,
          'RATE_LIMITED',
          'Too many password vault requests. Please slow down and try again.',
          rateLimitHeaders(rl)
        ),
      };
    }
  }

  if (user.isAdmin === true) {
    throw new AuthError(
      'Administrator accounts are restricted to the Admin Portal and cannot access the User Vault.',
      403,
      'ADMIN_ACCOUNT_RESTRICTED'
    );
  }

  return { ok: true, user };
}

export async function handleListPasswords(
  req: NextRequest,
  overrides?: PasswordHandlerDeps
): Promise<NextResponse> {
  try {
    const gate = await enforcePasswordGate(req, 'passwordRead', overrides);
    if (!gate.ok) return gate.error;

    const searchParams = req.nextUrl.searchParams;
    const queryParsed = listPasswordsQuerySchema.safeParse({
      limit: searchParams.get('limit') ?? undefined,
      cursor: searchParams.get('cursor') ?? undefined,
    });
    if (!queryParsed.success) {
      return apiError(422, 'INVALID_QUERY', 'Invalid pagination parameters');
    }

    let cursor = null;
    if (queryParsed.data.cursor) {
      cursor = decodePasswordCursor(queryParsed.data.cursor);
      if (!cursor) {
        return apiError(422, 'INVALID_CURSOR', 'Malformed pagination cursor');
      }
    }

    const repo = overrides?.repo ?? createPasswordRepo();
    const snapshot = await repo.getVaultSnapshot(gate.user.uid, {
      limit: queryParsed.data.limit,
      cursor,
    });

    if (!snapshot.config) {
      return privateJson({
        configured: false,
        config: null,
        totalCount: 0,
        entries: [] as PublicEncryptedPasswordEntry[],
        nextCursor: null as string | null,
      });
    }

    return privateJson({
      configured: true,
      config: serializeConfig(snapshot.config),
      totalCount: snapshot.totalCount,
      entries: snapshot.entries.map(serializeEntry),
      nextCursor: snapshot.nextCursor ? encodePasswordCursor(snapshot.nextCursor) : null,
    });
  } catch (err) {
    return handlePasswordError(err);
  }
}

/**
 * Generates server-side unique `enrollmentId`, Microsoft Authenticator TOTP seed,
 * and 256-bit recovery pepper, persisted encrypted for 15 minutes until consumed atomically.
 */
export async function handleInitPasswordSetup(
  req: NextRequest,
  overrides?: PasswordHandlerDeps
): Promise<NextResponse> {
  try {
    const gate = await enforcePasswordGate(req, 'passwordMutate', overrides);
    if (!gate.ok) return gate.error;

    const bodyRes = await readBoundedJsonBody(req, MAX_SETUP_INIT_BODY_BYTES);
    if (!bodyRes.ok) {
      return bodyRes.tooLarge
        ? apiError(413, 'PAYLOAD_TOO_LARGE', 'Request payload exceeds maximum allowed size')
        : apiError(400, 'INVALID_JSON', 'Request body must be valid JSON');
    }
    const rawBody = bodyRes.empty ? {} : bodyRes.data;

    const parsed = passwordSetupInitSchema.safeParse(rawBody);
    if (!parsed.success) {
      return apiError(422, 'VALIDATION_ERROR', 'Invalid setup initialization mode');
    }

    const nowMs = overrides?.nowMs?.() ?? Date.now();
    if (parsed.data.mode === 'update_recovery' || parsed.data.mode === 'upgrade') {
      const recentErr = assertRecentInteractiveAuth(gate.user, nowMs);
      if (recentErr) return recentErr;
    }

    const repo = overrides?.repo ?? createPasswordRepo();
    const existing = await repo.getVaultConfig(gate.user.uid);

    let vaultId: string;
    if (parsed.data.mode === 'setup') {
      if (existing) {
        return apiError(409, 'VAULT_ALREADY_CONFIGURED', 'Password vault is already configured');
      }
      vaultId = crypto.randomUUID();
    } else if (parsed.data.mode === 'upgrade') {
      if (!existing) {
        return apiError(409, 'VAULT_NOT_CONFIGURED', 'Password vault has not been initialized yet');
      }
      if (existing.version !== 1) {
        return apiError(409, 'VAULT_ALREADY_UPGRADED', 'Password vault is already upgraded to v2');
      }
      vaultId = existing.vaultId;
    } else {
      if (!existing) {
        return apiError(409, 'VAULT_NOT_CONFIGURED', 'Password vault has not been initialized yet');
      }
      if (existing.version !== 2) {
        return apiError(409, 'VAULT_UPGRADE_REQUIRED', 'Upgrade your vault to v2 first');
      }
      vaultId = existing.vaultId;
    }

    const enrollmentId = crypto.randomUUID();
    const totp = generateTotpSecret();
    const pepper = generateRecoveryPepper();
    const totpWrap = generateTotpWrapKey();
    let totpSecretEnc: string;
    let recoveryPepperEnc: string;
    let totpWrapKeyEnc: string;
    try {
      totpSecretEnc = encryptServerSecret(totp.rawBytes, {
        userId: gate.user.uid,
        vaultId,
        purpose: 'totp',
      });
      recoveryPepperEnc = encryptServerSecret(pepper.rawBytes, {
        userId: gate.user.uid,
        vaultId,
        purpose: 'pepper',
      });
      totpWrapKeyEnc = encryptServerSecret(totpWrap.rawBytes, {
        userId: gate.user.uid,
        vaultId,
        purpose: 'totp-wrap',
      });
    } finally {
      totp.rawBytes.fill(0);
      pepper.rawBytes.fill(0);
      totpWrap.rawBytes.fill(0);
    }

    await repo.upsertPendingSetup(gate.user.uid, {
      enrollmentId,
      vaultId,
      mode: parsed.data.mode,
      totpSecretEnc,
      recoveryPepperEnc,
      totpWrapKeyEnc,
      expiresAt: new Date(nowMs + PENDING_SETUP_TTL_MS),
      now: new Date(nowMs),
    });

    const otpauthUri = buildOtpAuthUri(gate.user.email ?? gate.user.uid, totp.base32);
    return privateJson({
      enrollmentId,
      vaultId,
      recoveryPepper: pepper.base64,
      totpWrapKey: totpWrap.base64,
      totpSecretBase32: totp.base32,
      otpauthUri,
      expiresInSeconds: Math.floor(PENDING_SETUP_TTL_MS / 1000),
    });
  } catch (err) {
    return handlePasswordError(err);
  }
}

export async function handleSetupPasswordVault(
  req: NextRequest,
  overrides?: PasswordHandlerDeps
): Promise<NextResponse> {
  try {
    const gate = await enforcePasswordGate(req, 'passwordMutate', overrides);
    if (!gate.ok) return gate.error;

    const bodyRes = await readBoundedJsonBody(req, MAX_SETUP_BODY_BYTES);
    if (!bodyRes.ok || bodyRes.empty) {
      return !bodyRes.ok && bodyRes.tooLarge
        ? apiError(413, 'PAYLOAD_TOO_LARGE', 'Vault setup payload exceeds maximum allowed size')
        : apiError(400, 'INVALID_JSON', 'Request body must be valid JSON');
    }

    const parsed = passwordVaultSetupSchema.safeParse(bodyRes.data);
    if (!parsed.success) {
      return apiError(
        422,
        'VALIDATION_ERROR',
        parsed.error.issues[0]?.message ?? 'Invalid vault setup payload'
      );
    }

    const nowMs = overrides?.nowMs?.() ?? Date.now();
    const recoveryProofMac =
      parsed.data.enableQuestion && parsed.data.proofHash
        ? computeRecoveryProofMac(parsed.data.proofHash, {
            userId: gate.user.uid,
            vaultId: parsed.data.vaultId,
          })
        : null;
    const dekCommitmentMac = computeDekCommitmentMac(parsed.data.dekProof, {
      userId: gate.user.uid,
      vaultId: parsed.data.vaultId,
    });

    const repo = overrides?.repo ?? createPasswordRepo();
    const created = await repo.createVaultConfigV2(
      gate.user.uid,
      {
        enrollmentId: parsed.data.enrollmentId,
        vaultId: parsed.data.vaultId,
        kdfSalt: parsed.data.kdfSalt,
        kdfIterations: parsed.data.kdfIterations,
        verifierIv: parsed.data.verifierIv,
        verifierCiphertext: parsed.data.verifierCiphertext,
        masterWrappedDek: parsed.data.masterWrappedDek,
        masterWrappedDekIv: parsed.data.masterWrappedDekIv,
        dekCommitmentMac,
        enableQuestion: parsed.data.enableQuestion,
        recoveryQuestion: parsed.data.recoveryQuestion ?? null,
        recoverySalt: parsed.data.recoverySalt ?? null,
        recoveryIterations: parsed.data.recoveryIterations ?? null,
        recoveryProofMac,
        recoveryWrappedDek: parsed.data.recoveryWrappedDek ?? null,
        recoveryWrappedDekIv: parsed.data.recoveryWrappedDekIv ?? null,
        enableTotp: parsed.data.enableTotp,
        totpCode: parsed.data.totpCode,
        totpWrappedDek: parsed.data.totpWrappedDek ?? null,
        totpWrappedDekIv: parsed.data.totpWrappedDekIv ?? null,
        version: 2,
      },
      new Date(nowMs)
    );

    return privateJson(
      {
        configured: true,
        config: serializeConfig(created),
      },
      { status: 201 }
    );
  } catch (err) {
    return handlePasswordError(err);
  }
}

/**
 * Returns non-sensitive recovery prompt metadata (question text, recovery KDF salt, TOTP flag).
 * NEVER exposes `recoveryWrappedDek`, `recoveryPepper`, `recoveryProofMac`, `dekCommitmentMac`, or `totpSecret`.
 */
export async function handleGetRecoveryMeta(
  req: NextRequest,
  overrides?: PasswordHandlerDeps
): Promise<NextResponse> {
  try {
    const gate = await enforcePasswordGate(req, 'passwordRead', overrides);
    if (!gate.ok) return gate.error;

    const repo = overrides?.repo ?? createPasswordRepo();
    const config = await repo.getVaultConfig(gate.user.uid);
    if (!config) {
      const empty: PublicRecoveryMeta = {
        configured: false,
        recoverable: false,
        questionRecoveryAvailable: false,
        totpRecoveryAvailable: false,
        totpNeedsSync: false,
        vaultId: null,
        recoveryQuestion: null,
        recoverySalt: null,
        recoveryIterations: null,
        totpEnabled: false,
      };
      return privateJson(empty);
    }

    const caps = computeRecoveryCapabilities(config);

    const payload: PublicRecoveryMeta = {
      configured: true,
      recoverable: caps.recoverable,
      questionRecoveryAvailable: caps.questionRecoveryAvailable,
      totpRecoveryAvailable: caps.totpRecoveryAvailable,
      totpNeedsSync: caps.totpNeedsSync,
      vaultId: config.vaultId,
      recoveryQuestion: caps.questionRecoveryAvailable ? (config.recoveryQuestion ?? null) : null,
      recoverySalt: caps.questionRecoveryAvailable ? (config.recoverySalt ?? null) : null,
      recoveryIterations: caps.questionRecoveryAvailable ? (config.recoveryIterations ?? null) : null,
      totpEnabled: Boolean(config.totpEnabled),
    };
    return privateJson(payload);
  } catch (err) {
    return handlePasswordError(err);
  }
}

/**
 * Atomically verifies Recovery Answer proofHash + optional Microsoft Authenticator TOTP
 * inside a FOR UPDATE DB transaction, guarded by recent Google sign-in + 5/15m & 15/24h UID limits.
 */
export async function handleRecoveryChallenge(
  req: NextRequest,
  overrides?: PasswordHandlerDeps
): Promise<NextResponse> {
  try {
    // Pre-auth IP check + Firebase auth + user-only check (does NOT burn recovery quota yet)
    const gate = await enforcePasswordGate(req, null, overrides);
    if (!gate.ok) return gate.error;

    // Require recent interactive Google auth BEFORE consuming a recovery attempt token
    const nowMs = overrides?.nowMs?.() ?? Date.now();
    const recentErr = assertRecentInteractiveAuth(gate.user, nowMs);
    if (recentErr) return recentErr;

    const bodyRes = await readBoundedJsonBody(req, MAX_RECOVERY_BODY_BYTES);
    if (!bodyRes.ok || bodyRes.empty) {
      return !bodyRes.ok && bodyRes.tooLarge
        ? apiError(413, 'PAYLOAD_TOO_LARGE', 'Recovery payload exceeds maximum allowed size')
        : apiError(400, 'INVALID_JSON', 'Request body must be valid JSON');
    }

    const parsed = passwordRecoveryChallengeSchema.safeParse(bodyRes.data);
    if (!parsed.success) {
      return apiError(
        422,
        'VALIDATION_ERROR',
        parsed.error.issues[0]?.message ?? 'Invalid recovery verification payload'
      );
    }

    // Strict post-auth per-UID challenge rate limits: 5/15min AND 15/24h (anti-brute-force)
    const rateLimiter = overrides?.rateLimiter ?? checkRateLimit;
    const rlShort = await rateLimiter('passwordRecoveryChallenge', gate.user.uid);
    if (!rlShort.allowed) {
      return apiError(
        429,
        'RATE_LIMITED',
        'Too many recovery attempts. Please wait 15 minutes and try again.',
        rateLimitHeaders(rlShort)
      );
    }
    const rlDaily = await rateLimiter('passwordRecoveryDaily', gate.user.uid);
    if (!rlDaily.allowed) {
      return apiError(
        429,
        'RATE_LIMITED',
        'Daily recovery attempt limit reached. Please try again tomorrow.',
        rateLimitHeaders(rlDaily)
      );
    }

    const repo = overrides?.repo ?? createPasswordRepo();
    const result = await repo.executeRecoveryChallenge(
      gate.user.uid,
      parsed.data.method === 'totp'
        ? {
            method: 'totp',
            totpCode: parsed.data.totpCode!,
            now: new Date(nowMs),
            grantExpiresAt: new Date(nowMs + RECOVERY_GRANT_TTL_MS),
          }
        : {
            method: 'question',
            proofHash: parsed.data.proofHash!,
            now: new Date(nowMs),
            grantExpiresAt: new Date(nowMs + RECOVERY_GRANT_TTL_MS),
          }
    );

    return privateJson({
      ...result,
      expiresInSeconds: Math.floor(RECOVERY_GRANT_TTL_MS / 1000),
    });
  } catch (err) {
    return handlePasswordError(err);
  }
}

/**
 * Completes Non-Destructive Master Passphrase Reset using its own dedicated rate-limit bucket
 * so completing a valid 5th challenge can never self-throttle. Consumes single-use grantId,
 * verifies `dekProof` commitment, checks `verifierIv` non-reuse, and keeps all saved passwords intact.
 */
export async function handleRecoveryComplete(
  req: NextRequest,
  overrides?: PasswordHandlerDeps
): Promise<NextResponse> {
  try {
    const gate = await enforcePasswordGate(req, 'passwordRecoveryComplete', overrides);
    if (!gate.ok) return gate.error;

    const nowMs = overrides?.nowMs?.() ?? Date.now();
    const recentErr = assertRecentInteractiveAuth(gate.user, nowMs);
    if (recentErr) return recentErr;

    const bodyRes = await readBoundedJsonBody(req, MAX_RECOVERY_BODY_BYTES);
    if (!bodyRes.ok || bodyRes.empty) {
      return !bodyRes.ok && bodyRes.tooLarge
        ? apiError(413, 'PAYLOAD_TOO_LARGE', 'Recovery completion payload exceeds maximum size')
        : apiError(400, 'INVALID_JSON', 'Request body must be valid JSON');
    }

    const parsed = passwordRecoveryCompleteSchema.safeParse(bodyRes.data);
    if (!parsed.success) {
      return apiError(
        422,
        'VALIDATION_ERROR',
        parsed.error.issues[0]?.message ?? 'Invalid recovery completion payload'
      );
    }

    const repo = overrides?.repo ?? createPasswordRepo();
    const updated = await repo.completeRecoveryMasterRotation(
      gate.user.uid,
      parsed.data.grantId,
      parsed.data.vaultId,
      {
        kdfSalt: parsed.data.kdfSalt,
        kdfIterations: parsed.data.kdfIterations,
        verifierIv: parsed.data.verifierIv,
        verifierCiphertext: parsed.data.verifierCiphertext,
        masterWrappedDek: parsed.data.masterWrappedDek,
        masterWrappedDekIv: parsed.data.masterWrappedDekIv,
        dekProof: parsed.data.dekProof,
        now: new Date(nowMs),
      }
    );

    return privateJson({
      recovered: true,
      config: serializeConfig(updated),
    });
  } catch (err) {
    return handlePasswordError(err);
  }
}

/**
 * Updates Recovery Question/Answer and/or Microsoft Authenticator TOTP on an existing v2 vault.
 * Requires recent Google sign-in + cryptographic DEK ownership proof (`dekProof`) +
 * current valid TOTP code if 2FA is already enabled (prevents locked-vault sabotage).
 */
export async function handleUpdateRecoverySettings(
  req: NextRequest,
  overrides?: PasswordHandlerDeps
): Promise<NextResponse> {
  try {
    const gate = await enforcePasswordGate(req, 'passwordMutate', overrides);
    if (!gate.ok) return gate.error;

    const nowMs = overrides?.nowMs?.() ?? Date.now();
    const recentErr = assertRecentInteractiveAuth(gate.user, nowMs);
    if (recentErr) return recentErr;

    const bodyRes = await readBoundedJsonBody(req, MAX_SETUP_BODY_BYTES);
    if (!bodyRes.ok || bodyRes.empty) {
      return !bodyRes.ok && bodyRes.tooLarge
        ? apiError(413, 'PAYLOAD_TOO_LARGE', 'Recovery settings payload exceeds maximum size')
        : apiError(400, 'INVALID_JSON', 'Request body must be valid JSON');
    }

    const parsed = passwordRecoverySettingsSchema.safeParse(bodyRes.data);
    if (!parsed.success) {
      return apiError(
        422,
        'VALIDATION_ERROR',
        parsed.error.issues[0]?.message ?? 'Invalid recovery settings payload'
      );
    }

    const recoveryProofMac =
      parsed.data.enableQuestion && parsed.data.proofHash
        ? computeRecoveryProofMac(parsed.data.proofHash, {
            userId: gate.user.uid,
            vaultId: parsed.data.vaultId,
          })
        : null;

    const repo = overrides?.repo ?? createPasswordRepo();
    const updated = await repo.updateRecoverySettings(gate.user.uid, {
      enrollmentId: parsed.data.enrollmentId,
      vaultId: parsed.data.vaultId,
      dekProof: parsed.data.dekProof,
      enableQuestion: parsed.data.enableQuestion,
      recoveryQuestion: parsed.data.recoveryQuestion ?? null,
      recoverySalt: parsed.data.recoverySalt ?? null,
      recoveryIterations: parsed.data.recoveryIterations ?? null,
      recoveryProofMac,
      recoveryWrappedDek: parsed.data.recoveryWrappedDek ?? null,
      recoveryWrappedDekIv: parsed.data.recoveryWrappedDekIv ?? null,
      enableTotp: parsed.data.enableTotp,
      totpCode: parsed.data.totpCode,
      totpWrappedDek: parsed.data.totpWrappedDek ?? null,
      totpWrappedDekIv: parsed.data.totpWrappedDekIv ?? null,
      now: new Date(nowMs),
    });

    return privateJson({
      updated: true,
      config: serializeConfig(updated),
    });
  } catch (err) {
    return handlePasswordError(err);
  }
}

/**
 * Atomically upgrades a legacy v1 vault and all its saved entries to v2 Envelope Encryption
 * in a single batched SQL update preserving entry sort order.
 */
export async function handleUpgradeVaultV1ToV2(
  req: NextRequest,
  overrides?: PasswordHandlerDeps
): Promise<NextResponse> {
  try {
    const gate = await enforcePasswordGate(req, 'passwordMutate', overrides);
    if (!gate.ok) return gate.error;

    const nowMs = overrides?.nowMs?.() ?? Date.now();
    const recentErr = assertRecentInteractiveAuth(gate.user, nowMs);
    if (recentErr) return recentErr;

    const bodyRes = await readBoundedJsonBody(req, MAX_UPGRADE_BODY_BYTES);
    if (!bodyRes.ok || bodyRes.empty) {
      return !bodyRes.ok && bodyRes.tooLarge
        ? apiError(413, 'PAYLOAD_TOO_LARGE', 'Vault upgrade payload exceeds maximum allowed size')
        : apiError(400, 'INVALID_JSON', 'Request body must be valid JSON');
    }

    const parsed = passwordVaultUpgradeV2Schema.safeParse(bodyRes.data);
    if (!parsed.success) {
      return apiError(
        422,
        'VALIDATION_ERROR',
        parsed.error.issues[0]?.message ?? 'Invalid vault upgrade payload'
      );
    }

    const recoveryProofMac =
      parsed.data.enableQuestion && parsed.data.proofHash
        ? computeRecoveryProofMac(parsed.data.proofHash, {
            userId: gate.user.uid,
            vaultId: parsed.data.vaultId,
          })
        : null;
    const dekCommitmentMac = computeDekCommitmentMac(parsed.data.dekProof, {
      userId: gate.user.uid,
      vaultId: parsed.data.vaultId,
    });

    const repo = overrides?.repo ?? createPasswordRepo();
    const updated = await repo.upgradeVaultV1ToV2(
      gate.user.uid,
      {
        enrollmentId: parsed.data.enrollmentId,
        vaultId: parsed.data.vaultId,
        kdfSalt: parsed.data.kdfSalt,
        kdfIterations: parsed.data.kdfIterations,
        verifierIv: parsed.data.verifierIv,
        verifierCiphertext: parsed.data.verifierCiphertext,
        masterWrappedDek: parsed.data.masterWrappedDek,
        masterWrappedDekIv: parsed.data.masterWrappedDekIv,
        dekCommitmentMac,
        enableQuestion: parsed.data.enableQuestion,
        recoveryQuestion: parsed.data.recoveryQuestion ?? null,
        recoverySalt: parsed.data.recoverySalt ?? null,
        recoveryIterations: parsed.data.recoveryIterations ?? null,
        recoveryProofMac,
        recoveryWrappedDek: parsed.data.recoveryWrappedDek ?? null,
        recoveryWrappedDekIv: parsed.data.recoveryWrappedDekIv ?? null,
        enableTotp: parsed.data.enableTotp,
        totpCode: parsed.data.totpCode,
        totpWrappedDek: parsed.data.totpWrappedDek ?? null,
        totpWrappedDekIv: parsed.data.totpWrappedDekIv ?? null,
        version: 2,
      },
      parsed.data.entries,
      new Date(nowMs)
    );

    return privateJson({
      upgraded: true,
      config: serializeConfig(updated),
    });
  } catch (err) {
    return handlePasswordError(err);
  }
}

export async function handleResetPasswordVault(
  req: NextRequest,
  overrides?: PasswordHandlerDeps
): Promise<NextResponse> {
  try {
    const gate = await enforcePasswordGate(req, 'passwordReset', overrides);
    if (!gate.ok) return gate.error;

    const nowMs = overrides?.nowMs?.() ?? Date.now();
    const recentErr = assertRecentInteractiveAuth(gate.user, nowMs);
    if (recentErr) return recentErr;

    const bodyRes = await readBoundedJsonBody(req, MAX_RESET_BODY_BYTES);
    if (!bodyRes.ok || bodyRes.empty) {
      return !bodyRes.ok && bodyRes.tooLarge
        ? apiError(413, 'PAYLOAD_TOO_LARGE', 'Reset payload exceeds maximum allowed size')
        : apiError(400, 'INVALID_JSON', 'Request body must be valid JSON');
    }

    const parsed = passwordVaultResetSchema.safeParse(bodyRes.data);
    if (!parsed.success) {
      return apiError(422, 'VALIDATION_ERROR', 'Explicit reset confirmation is required');
    }

    const repo = overrides?.repo ?? createPasswordRepo();
    await repo.resetVault(gate.user.uid);
    return privateJson({ reset: true });
  } catch (err) {
    return handlePasswordError(err);
  }
}

export async function handleCreatePasswordEntry(
  req: NextRequest,
  overrides?: PasswordHandlerDeps
): Promise<NextResponse> {
  try {
    const gate = await enforcePasswordGate(req, 'passwordMutate', overrides);
    if (!gate.ok) return gate.error;

    const bodyRes = await readBoundedJsonBody(req, MAX_ENTRY_BODY_BYTES);
    if (!bodyRes.ok || bodyRes.empty) {
      return !bodyRes.ok && bodyRes.tooLarge
        ? apiError(413, 'PAYLOAD_TOO_LARGE', 'Encrypted password payload exceeds maximum size')
        : apiError(400, 'INVALID_JSON', 'Request body must be valid JSON');
    }

    const parsed = passwordEntryCreateSchema.safeParse(bodyRes.data);
    if (!parsed.success) {
      return apiError(
        422,
        'VALIDATION_ERROR',
        parsed.error.issues[0]?.message ?? 'Invalid encrypted password payload'
      );
    }

    const repo = overrides?.repo ?? createPasswordRepo();
    const created = await repo.createEntry(gate.user.uid, parsed.data);
    return privateJson({ entry: serializeEntry(created) }, { status: 201 });
  } catch (err) {
    return handlePasswordError(err);
  }
}

export async function handleUpdatePasswordEntry(
  req: NextRequest,
  rawId: string,
  overrides?: PasswordHandlerDeps
): Promise<NextResponse> {
  try {
    const gate = await enforcePasswordGate(req, 'passwordMutate', overrides);
    if (!gate.ok) return gate.error;

    const idParsed = passwordEntryIdParamSchema.safeParse(rawId);
    if (!idParsed.success) {
      return apiError(422, 'INVALID_ID', 'Invalid password entry identifier');
    }

    const bodyRes = await readBoundedJsonBody(req, MAX_ENTRY_BODY_BYTES);
    if (!bodyRes.ok || bodyRes.empty) {
      return !bodyRes.ok && bodyRes.tooLarge
        ? apiError(413, 'PAYLOAD_TOO_LARGE', 'Encrypted password payload exceeds maximum size')
        : apiError(400, 'INVALID_JSON', 'Request body must be valid JSON');
    }

    const parsed = passwordEntryUpdateSchema.safeParse(bodyRes.data);
    if (!parsed.success) {
      return apiError(
        422,
        'VALIDATION_ERROR',
        parsed.error.issues[0]?.message ?? 'Invalid encrypted password payload'
      );
    }

    const repo = overrides?.repo ?? createPasswordRepo();
    const updated = await repo.updateEntry(gate.user.uid, idParsed.data, parsed.data);
    if (!updated) {
      return apiError(404, 'NOT_FOUND', 'Password entry not found');
    }

    return privateJson({ entry: serializeEntry(updated) });
  } catch (err) {
    return handlePasswordError(err);
  }
}

export async function handleDeletePasswordEntry(
  req: NextRequest,
  rawId: string,
  overrides?: PasswordHandlerDeps
): Promise<NextResponse> {
  try {
    const gate = await enforcePasswordGate(req, 'passwordMutate', overrides);
    if (!gate.ok) return gate.error;

    const idParsed = passwordEntryIdParamSchema.safeParse(rawId);
    if (!idParsed.success) {
      return apiError(422, 'INVALID_ID', 'Invalid password entry identifier');
    }

    const searchParams = req.nextUrl.searchParams;
    const rawVaultId = searchParams.get('vaultId') ?? undefined;
    const rawVersion = searchParams.get('version') ?? undefined;
    let epoch: { vaultId: string; version: number } | undefined;
    if (rawVaultId !== undefined || rawVersion !== undefined) {
      const epochParsed = passwordDeleteQuerySchema.safeParse({
        vaultId: rawVaultId,
        version: rawVersion,
      });
      if (!epochParsed.success || !epochParsed.data.vaultId || !epochParsed.data.version) {
        return apiError(422, 'VALIDATION_ERROR', 'Invalid vault epoch query parameters');
      }
      epoch = {
        vaultId: epochParsed.data.vaultId,
        version: epochParsed.data.version,
      };
    }

    const repo = overrides?.repo ?? createPasswordRepo();
    const deleted = await repo.deleteEntry(gate.user.uid, idParsed.data, epoch);
    if (!deleted) {
      return apiError(404, 'NOT_FOUND', 'Password entry not found');
    }

    return privateJson({ deleted: true, id: idParsed.data });
  } catch (err) {
    return handlePasswordError(err);
  }
}
