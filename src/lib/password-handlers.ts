import type { NextRequest, NextResponse } from 'next/server';
import type { PasswordEntryRow, PasswordVaultConfig } from '@/db/schema';
import { AuthError, requireAuth, type AuthenticatedUser, type TokenVerifier } from './auth';
import { apiError, getTrustedClientIp, privateJson } from './http';
import {
  createPasswordRepo,
  EntryIdConflictError,
  IvReuseError,
  PasswordLimitExceededError,
  VaultAlreadyConfiguredError,
  VaultEpochMismatchError,
  VaultNotConfiguredError,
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
  passwordEntryCreateSchema,
  passwordEntryIdParamSchema,
  passwordEntryUpdateSchema,
  passwordVaultResetSchema,
  passwordVaultSetupSchema,
} from './validation';

const MAX_RESET_BODY_BYTES = 512;
const MAX_SETUP_BODY_BYTES = 4_096;
const MAX_ENTRY_BODY_BYTES = 24_576;
const RECENT_AUTH_MAX_AGE_SECONDS = 15 * 60; // 15 minutes

export interface PublicVaultConfig {
  vaultId: string;
  kdfSalt: string;
  kdfIterations: number;
  verifierIv: string;
  verifierCiphertext: string;
  version: number;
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
}

function serializeConfig(row: PasswordVaultConfig): PublicVaultConfig {
  return {
    vaultId: row.vaultId,
    kdfSalt: row.kdfSalt,
    kdfIterations: row.kdfIterations,
    verifierIv: row.verifierIv,
    verifierCiphertext: row.verifierCiphertext,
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
  if (err instanceof VaultEpochMismatchError) {
    return apiError(409, 'VAULT_EPOCH_MISMATCH', err.message);
  }
  if (err instanceof EntryIdConflictError) {
    return apiError(409, 'ENTRY_ID_CONFLICT', err.message);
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
  | { ok: true; data: unknown }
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
    return { ok: false, tooLarge: false };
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
    return { ok: false, tooLarge: false };
  }

  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }

  try {
    const text = new TextDecoder('utf-8', { fatal: true }).decode(merged);
    return { ok: true, data: JSON.parse(text) };
  } catch {
    return { ok: false, tooLarge: false };
  }
}

type PasswordGateResult =
  | { ok: false; error: NextResponse }
  | { ok: true; user: AuthenticatedUser };

async function enforcePasswordGate(
  req: NextRequest,
  tier: 'passwordRead' | 'passwordMutate' | 'passwordReset',
  overrides?: Pick<PasswordHandlerDeps, 'verifyToken' | 'rateLimiter'>
): Promise<PasswordGateResult> {
  const rateLimiter = overrides?.rateLimiter ?? checkRateLimit;
  const ip = getTrustedClientIp(req);

  // Separate pre-auth IP tier prevents unauthenticated traffic from exhausting a user's UID bucket,
  // and fails closed onto a bounded `ip:unknown` bucket in production if proxy headers are absent.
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

  // Strict portal separation: administrator accounts cannot access the User Password Vault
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

    // Lazy DB initialization ONLY after authentication, rate limiting, and query validation pass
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

export async function handleSetupPasswordVault(
  req: NextRequest,
  overrides?: PasswordHandlerDeps
): Promise<NextResponse> {
  try {
    const gate = await enforcePasswordGate(req, 'passwordMutate', overrides);
    if (!gate.ok) return gate.error;

    const bodyRes = await readBoundedJsonBody(req, MAX_SETUP_BODY_BYTES);
    if (!bodyRes.ok) {
      return bodyRes.tooLarge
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

    const repo = overrides?.repo ?? createPasswordRepo();
    const created = await repo.createVaultConfig(gate.user.uid, parsed.data);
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

export async function handleResetPasswordVault(
  req: NextRequest,
  overrides?: PasswordHandlerDeps
): Promise<NextResponse> {
  try {
    const gate = await enforcePasswordGate(req, 'passwordReset', overrides);
    if (!gate.ok) return gate.error;

    // Require recent interactive authentication (<= 15 minutes) before irreversible vault wipe
    const nowSec = Math.floor(Date.now() / 1000);
    const authAgeSec =
      typeof gate.user.authTime === 'number' ? nowSec - gate.user.authTime : Number.POSITIVE_INFINITY;
    if (
      !Number.isFinite(authAgeSec) ||
      authAgeSec > RECENT_AUTH_MAX_AGE_SECONDS ||
      authAgeSec < -300
    ) {
      return apiError(
        403,
        'RECENT_AUTH_REQUIRED',
        'Please re-verify your Google account to reset your Password Vault.'
      );
    }

    const bodyRes = await readBoundedJsonBody(req, MAX_RESET_BODY_BYTES);
    if (!bodyRes.ok) {
      return bodyRes.tooLarge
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
    if (!bodyRes.ok) {
      return bodyRes.tooLarge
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
    if (!bodyRes.ok) {
      return bodyRes.tooLarge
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

    const repo = overrides?.repo ?? createPasswordRepo();
    const deleted = await repo.deleteEntry(gate.user.uid, idParsed.data);
    if (!deleted) {
      return apiError(404, 'NOT_FOUND', 'Password entry not found');
    }

    return privateJson({ deleted: true, id: idParsed.data });
  } catch (err) {
    return handlePasswordError(err);
  }
}
