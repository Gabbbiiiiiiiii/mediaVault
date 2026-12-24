import type { NextRequest, NextResponse } from 'next/server';
import type { MediaCategory, MediaStatus } from '@/db/schema';
import {
  AuthError,
  isAdminDecodedToken,
  requireAuth,
  type AuthenticatedUser,
  type TokenVerifier,
} from './auth';
import { calculateSystemBilling, type SystemBillingReport } from './billing';
import { getFirebaseAdminAuth } from './firebase-admin';
import { apiError, getTrustedClientIp, privateJson } from './http';
import {
  createAdminRepo,
  type AdminRepository,
  type AdminUserStorageAggregate,
} from './media-repo';
import {
  checkRateLimit,
  rateLimitHeaders,
  type RateLimitResult,
  type RateLimitTier,
} from './rate-limit';
import {
  adminUpdateQuotaSchema,
  adminUpdateStatusSchema,
  firebaseUidParamSchema,
  getDefaultUserQuotaBytes,
} from './validation';

export interface DirectoryUserRecord {
  uid: string;
  email: string | null;
  displayName: string | null;
  disabled: boolean;
  emailVerified: boolean;
  hasAdminClaim: boolean;
  createdAt: string | null;
  lastSignInAt: string | null;
  lastRefreshAt?: string | null;
}

export interface AdminAuthDirectory {
  listAllUsers(maxUsers?: number): Promise<{ users: DirectoryUserRecord[]; truncated: boolean }>;
  getUser(uid: string): Promise<DirectoryUserRecord | null>;
  setUserDisabled(uid: string, disabled: boolean): Promise<{ uid: string; disabled: boolean }>;
}

export interface AdminUserSummary {
  uid: string;
  email: string | null;
  displayName: string | null;
  disabled: boolean;
  isAdmin: boolean;
  createdAt: string | null;
  lastSignInAt: string | null;
  usedBytes: number;
  quotaBytes: number;
  countsByStatus: Record<MediaStatus, number>;
}

export interface AdminOverviewResponse {
  generatedAt: string;
  usersTruncated: boolean;
  summary: {
    totalUsers: number;
    activeUsers: number;
    bannedUsers: number;
    monthlyActiveUsers30d: number;
    totalStoredBytes: number;
    totalAllocatedQuotaBytes: number;
    bytesByStatus: Record<MediaStatus, number>;
    countsByStatus: Record<MediaStatus, number>;
    countsByCategory: Record<MediaCategory, number>;
    totalMediaItems: number;
    totalThumbnails: number;
    recentUploads30d: number;
    pgDatabaseSizeBytes: number;
  };
  billing: SystemBillingReport;
  users: AdminUserSummary[];
}

export interface AdminHandlerDeps {
  verifyToken?: TokenVerifier;
  rateLimiter?: (tier: RateLimitTier, key: string) => Promise<RateLimitResult>;
  adminRepo?: AdminRepository;
  directory?: AdminAuthDirectory;
}

function toIsoOrNull(raw: string | null | undefined): string | null {
  if (!raw) return null;
  const ts = Date.parse(raw);
  return Number.isFinite(ts) ? new Date(ts).toISOString() : null;
}

function toEpochMs(raw: string | null | undefined): number {
  if (!raw) return 0;
  const ts = Date.parse(raw);
  return Number.isFinite(ts) ? ts : 0;
}

function createFirebaseAdminDirectory(): AdminAuthDirectory {
  return {
    async listAllUsers(maxUsers = 5000) {
      const auth = getFirebaseAdminAuth();
      const users: DirectoryUserRecord[] = [];
      let pageToken: string | undefined;
      let truncated = false;

      do {
        const remaining = maxUsers - users.length;
        if (remaining <= 0) {
          truncated = true;
          break;
        }
        const batchSize = Math.min(1000, remaining);
        const page = await auth.listUsers(batchSize, pageToken);
        for (const u of page.users) {
          users.push({
            uid: u.uid,
            email: u.email ?? null,
            displayName: u.displayName ?? null,
            disabled: Boolean(u.disabled),
            emailVerified: Boolean(u.emailVerified),
            hasAdminClaim: u.customClaims?.admin === true,
            createdAt: toIsoOrNull(u.metadata.creationTime),
            lastSignInAt: toIsoOrNull(u.metadata.lastSignInTime),
            lastRefreshAt: toIsoOrNull(u.metadata.lastRefreshTime),
          });
        }
        pageToken = page.pageToken;
        if (pageToken && users.length >= maxUsers) {
          truncated = true;
          break;
        }
      } while (pageToken);

      return { users, truncated };
    },

    async getUser(uid) {
      const auth = getFirebaseAdminAuth();
      try {
        const u = await auth.getUser(uid);
        return {
          uid: u.uid,
          email: u.email ?? null,
          displayName: u.displayName ?? null,
          disabled: Boolean(u.disabled),
          emailVerified: Boolean(u.emailVerified),
          hasAdminClaim: u.customClaims?.admin === true,
          createdAt: toIsoOrNull(u.metadata.creationTime),
          lastSignInAt: toIsoOrNull(u.metadata.lastSignInTime),
          lastRefreshAt: toIsoOrNull(u.metadata.lastRefreshTime),
        };
      } catch (err: unknown) {
        const code =
          typeof err === 'object' && err !== null && 'code' in err
            ? String((err as { code?: unknown }).code)
            : '';
        if (code === 'auth/user-not-found') return null;
        throw err;
      }
    },

    async setUserDisabled(uid, disabled) {
      const auth = getFirebaseAdminAuth();
      await auth.updateUser(uid, { disabled });
      if (disabled) {
        // Retry token revocation once if transient error occurs so banned sessions do not linger
        try {
          await auth.revokeRefreshTokens(uid);
        } catch {
          try {
            await auth.revokeRefreshTokens(uid);
          } catch (revokeErr) {
            console.error(
              '[MediaVault Admin] User disabled in Firebase Auth, but revokeRefreshTokens failed:',
              revokeErr instanceof Error ? revokeErr.message : 'Unknown error'
            );
            throw revokeErr;
          }
        }
      }
      return { uid, disabled };
    },
  };
}

function handleAdminError(err: unknown): NextResponse {
  if (err instanceof AuthError) {
    return apiError(err.status, err.code, err.message);
  }
  console.error('[MediaVault Admin API Error]', err instanceof Error ? err.message : 'Unknown error');
  return apiError(500, 'INTERNAL_ERROR', 'Something went wrong');
}

async function readJsonBody(req: NextRequest): Promise<{ ok: true; data: unknown } | { ok: false }> {
  try {
    const data = await req.json();
    return { ok: true, data };
  } catch {
    return { ok: false };
  }
}

type AdminGateResult =
  | { ok: false; error: NextResponse }
  | { ok: true; admin: AuthenticatedUser & { isAdmin: true } };

/**
 * Enforces pre-auth IP throttling, verified non-revoked authentication,
 * per-UID throttling (even for non-admins to prevent Firebase RPC abuse),
 * and server-verified admin role BEFORE initializing DB or directory dependencies.
 */
async function enforceAdminGate(
  req: NextRequest,
  overrides?: Pick<AdminHandlerDeps, 'verifyToken' | 'rateLimiter'>
): Promise<AdminGateResult> {
  const rateLimiter = overrides?.rateLimiter ?? checkRateLimit;
  const ip = getTrustedClientIp(req);
  if (ip !== 'unknown' || process.env.NODE_ENV === 'production') {
    const preRl = await rateLimiter('adminPreAuth', `ip:${ip}`);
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

  // Rate-limit every authenticated caller BEFORE 403 rejection so non-admins cannot flood Firebase Auth
  const rl = await rateLimiter('admin', user.uid);
  if (!rl.allowed) {
    return {
      ok: false,
      error: apiError(
        429,
        'RATE_LIMITED',
        'Too many admin requests. Please slow down and try again.',
        rateLimitHeaders(rl)
      ),
    };
  }

  if (user.isAdmin !== true) {
    // Track repeated unauthorized admin probes with a 15-minute lockout window
    const deniedRl = await rateLimiter('adminDenied', user.uid);
    console.warn('[MediaVault Security] Denied unauthorized admin access attempt', {
      uid: user.uid,
      path: req.nextUrl.pathname,
      ip,
      remainingBeforeLockout: deniedRl.remaining,
    });
    if (!deniedRl.allowed) {
      return {
        ok: false,
        error: apiError(
          429,
          'ADMIN_ACCESS_LOCKED',
          'Too many unauthorized administrator access attempts. Try again later.',
          rateLimitHeaders(deniedRl)
        ),
      };
    }
    throw new AuthError('Administrator privileges required', 403, 'FORBIDDEN');
  }

  return { ok: true, admin: { ...user, isAdmin: true } };
}

/**
 * Dedicated server-side verification gate for the /admin portal.
 * Returns 200 ONLY for server-verified administrators; rejects all others with 401/403/429.
 */
export async function handleAdminVerify(
  req: NextRequest,
  overrides?: Pick<AdminHandlerDeps, 'verifyToken' | 'rateLimiter'>
): Promise<NextResponse> {
  try {
    const gate = await enforceAdminGate(req, overrides);
    if (!gate.ok) return gate.error;

    return privateJson({
      verified: true,
      uid: gate.admin.uid,
      email: gate.admin.email,
    });
  } catch (err) {
    return handleAdminError(err);
  }
}

/**
 * Dedicated server-side verification gate for the User Vault (/).
 * Returns 200 ONLY for standard (non-admin) users; strictly rejects admin accounts with 403.
 */
export async function handleUserVerify(
  req: NextRequest,
  overrides?: Pick<AdminHandlerDeps, 'verifyToken' | 'rateLimiter'>
): Promise<NextResponse> {
  try {
    const rateLimiter = overrides?.rateLimiter ?? checkRateLimit;
    const ip = getTrustedClientIp(req);
    if (ip !== 'unknown' || process.env.NODE_ENV === 'production') {
      const preRl = await rateLimiter('userPreAuth', `ip:${ip}`);
      if (!preRl.allowed) {
        return apiError(
          429,
          'RATE_LIMITED',
          'Too many requests. Please slow down and try again.',
          rateLimitHeaders(preRl)
        );
      }
    }

    const user = await requireAuth(req, overrides?.verifyToken);
    const rl = await rateLimiter('authMe', user.uid);
    if (!rl.allowed) {
      return apiError(
        429,
        'RATE_LIMITED',
        'Too many requests. Please slow down and try again.',
        rateLimitHeaders(rl)
      );
    }

    if (user.isAdmin === true) {
      console.warn('[MediaVault Security] Blocked admin account from User Vault', {
        uid: user.uid,
        path: req.nextUrl.pathname,
        ip,
      });
      throw new AuthError(
        'Administrator accounts are restricted to the Admin Portal and cannot access the User Vault.',
        403,
        'ADMIN_ACCOUNT_RESTRICTED'
      );
    }

    return privateJson({
      verified: true,
      uid: user.uid,
      email: user.email,
    });
  } catch (err) {
    return handleAdminError(err);
  }
}

export async function handleGetAuthMe(
  req: NextRequest,
  overrides?: Pick<AdminHandlerDeps, 'verifyToken' | 'rateLimiter'>
): Promise<NextResponse> {
  try {
    const rateLimiter = overrides?.rateLimiter ?? checkRateLimit;
    const ip = getTrustedClientIp(req);
    if (ip !== 'unknown' || process.env.NODE_ENV === 'production') {
      const preRl = await rateLimiter('userPreAuth', `ip:${ip}`);
      if (!preRl.allowed) {
        return apiError(
          429,
          'RATE_LIMITED',
          'Too many requests. Please slow down and try again.',
          rateLimitHeaders(preRl)
        );
      }
    }

    const user = await requireAuth(req, overrides?.verifyToken);
    const rl = await rateLimiter('authMe', user.uid);
    if (!rl.allowed) {
      return apiError(
        429,
        'RATE_LIMITED',
        'Too many requests. Please slow down and try again.',
        rateLimitHeaders(rl)
      );
    }

    return privateJson({
      uid: user.uid,
      email: user.email,
      isAdmin: user.isAdmin === true,
    });
  } catch (err) {
    return handleAdminError(err);
  }
}

export async function handleGetAdminOverview(
  req: NextRequest,
  overrides?: AdminHandlerDeps
): Promise<NextResponse> {
  try {
    const gate = await enforceAdminGate(req, overrides);
    if (!gate.ok) return gate.error;

    // Lazy dependency initialization ONLY after admin authz succeeds
    const adminRepo = overrides?.adminRepo ?? createAdminRepo();
    const directory = overrides?.directory ?? createFirebaseAdminDirectory();

    const [systemAgg, storageAggs, directoryRes] = await Promise.all([
      adminRepo.getSystemAggregateMetrics(),
      adminRepo.listUserStorageAggregates(),
      directory.listAllUsers(),
    ]);

    const defaultQuota = getDefaultUserQuotaBytes();
    const storageByUid = new Map<string, AdminUserStorageAggregate>();
    for (const s of storageAggs) {
      storageByUid.set(s.userId, s);
    }

    const thirtyDaysAgoMs = Date.now() - 30 * 24 * 60 * 60 * 1000;
    const seenUids = new Set<string>();
    const users: AdminUserSummary[] = [];

    let bannedUsers = 0;
    let monthlyActiveUsers30d = 0;
    let totalAllocatedQuotaBytes = 0;

    for (const u of directoryRes.users) {
      seenUids.add(u.uid);
      const userIsAdmin = isAdminDecodedToken({
        admin: u.hasAdminClaim,
        email: u.email,
        email_verified: u.emailVerified,
      });
      const storage = storageByUid.get(u.uid);
      const quotaBytes = userIsAdmin ? 0 : (storage?.quotaBytes ?? defaultQuota);
      const usedBytes = storage ? Math.max(storage.usedBytes, storage.storedBytes) : 0;

      if (u.disabled) {
        bannedUsers += 1;
        // Disabled accounts cannot upload more, but existing stored objects still incur R2 storage
        totalAllocatedQuotaBytes += storage?.storedBytes ?? 0;
      } else if (userIsAdmin) {
        // Admin accounts are strictly excluded from User Vault uploads (only legacy stored bytes count)
        totalAllocatedQuotaBytes += storage?.storedBytes ?? 0;
      } else {
        totalAllocatedQuotaBytes += Math.max(quotaBytes, storage?.storedBytes ?? 0);
      }

      // Firebase bills MAU on both interactive logins and token refreshes
      const latestActivityMs = Math.max(toEpochMs(u.lastRefreshAt), toEpochMs(u.lastSignInAt));
      if (latestActivityMs >= thirtyDaysAgoMs) {
        monthlyActiveUsers30d += 1;
      }

      users.push({
        uid: u.uid,
        email: u.email,
        displayName: u.displayName,
        disabled: u.disabled,
        isAdmin: userIsAdmin,
        createdAt: u.createdAt,
        lastSignInAt: u.lastSignInAt,
        usedBytes,
        quotaBytes,
        countsByStatus: storage?.countsByStatus ?? {
          pending: 0,
          active: 0,
          archived: 0,
          deleted: 0,
        },
      });
    }

    // Reconcile DB records not in the Firebase page:
    // - If directory is NOT truncated, they are genuine orphaned DB accounts still holding storage.
    // - If directory IS truncated (>5,000 Firebase users), do NOT falsely mark them as orphaned/disabled;
    //   still account for their quota/stored bytes in exposure calculations.
    for (const s of storageAggs) {
      if (seenUids.has(s.userId)) continue;
      if (directoryRes.truncated) {
        totalAllocatedQuotaBytes += Math.max(s.quotaBytes, s.storedBytes);
        continue;
      }
      totalAllocatedQuotaBytes += s.storedBytes;
      users.push({
        uid: s.userId,
        email: null,
        displayName: 'Orphaned account (removed in Firebase)',
        disabled: true,
        isAdmin: false,
        createdAt: null,
        lastSignInAt: null,
        usedBytes: Math.max(s.usedBytes, s.storedBytes),
        quotaBytes: s.quotaBytes,
        countsByStatus: s.countsByStatus,
      });
    }

    // Sort heaviest storage users first, then newest accounts by parsed epoch timestamp
    users.sort((a, b) => b.usedBytes - a.usedBytes || toEpochMs(b.createdAt) - toEpochMs(a.createdAt));

    const totalUsers = directoryRes.users.length;
    const activeUsers = Math.max(0, totalUsers - bannedUsers);
    const totalObjects = systemAgg.totalMediaItems + systemAgg.totalThumbnails;

    const billing = calculateSystemBilling({
      totalStoredBytes: systemAgg.totalStoredBytes,
      totalAllocatedQuotaBytes,
      totalObjects,
      recentUploads30d: systemAgg.recentUploads30d,
      pgDatabaseSizeBytes: systemAgg.pgDatabaseSizeBytes,
      totalUsers,
      monthlyActiveUsers30d,
      usersTruncated: directoryRes.truncated,
    });

    const payload: AdminOverviewResponse = {
      generatedAt: new Date().toISOString(),
      usersTruncated: directoryRes.truncated,
      summary: {
        totalUsers,
        activeUsers,
        bannedUsers,
        monthlyActiveUsers30d,
        totalStoredBytes: systemAgg.totalStoredBytes,
        totalAllocatedQuotaBytes,
        bytesByStatus: systemAgg.bytesByStatus,
        countsByStatus: systemAgg.countsByStatus,
        countsByCategory: systemAgg.countsByCategory,
        totalMediaItems: systemAgg.totalMediaItems,
        totalThumbnails: systemAgg.totalThumbnails,
        recentUploads30d: systemAgg.recentUploads30d,
        pgDatabaseSizeBytes: systemAgg.pgDatabaseSizeBytes,
      },
      billing,
      users,
    };

    return privateJson(payload);
  } catch (err) {
    return handleAdminError(err);
  }
}

export async function handleAdminUpdateUserQuota(
  req: NextRequest,
  rawUid: string,
  overrides?: AdminHandlerDeps
): Promise<NextResponse> {
  try {
    const gate = await enforceAdminGate(req, overrides);
    if (!gate.ok) return gate.error;

    const uidParsed = firebaseUidParamSchema.safeParse(rawUid);
    if (!uidParsed.success) {
      return apiError(422, 'INVALID_UID', 'Invalid user identifier');
    }

    const bodyRes = await readJsonBody(req);
    if (!bodyRes.ok) {
      return apiError(400, 'INVALID_JSON', 'Request body must be valid JSON');
    }

    const parsed = adminUpdateQuotaSchema.safeParse(bodyRes.data);
    if (!parsed.success) {
      return apiError(
        422,
        'VALIDATION_ERROR',
        parsed.error.issues[0]?.message ?? 'Invalid quota value'
      );
    }

    const directory = overrides?.directory ?? createFirebaseAdminDirectory();
    const targetUser = await directory.getUser(uidParsed.data);
    if (!targetUser) {
      return apiError(404, 'USER_NOT_FOUND', 'Target user account does not exist');
    }

    const targetIsAdmin = isAdminDecodedToken({
      admin: targetUser.hasAdminClaim,
      email: targetUser.email,
      email_verified: targetUser.emailVerified,
    });
    if (targetIsAdmin) {
      return apiError(
        403,
        'CANNOT_EDIT_ADMIN_QUOTA',
        'Administrator accounts do not have User Vault storage quotas'
      );
    }

    const adminRepo = overrides?.adminRepo ?? createAdminRepo();
    const updated = await adminRepo.setUserQuotaBytes(uidParsed.data, parsed.data.quotaBytes);

    return privateJson({
      uid: updated.userId,
      usedBytes: updated.usedBytes,
      quotaBytes: updated.quotaBytes,
    });
  } catch (err) {
    return handleAdminError(err);
  }
}

export async function handleAdminUpdateUserStatus(
  req: NextRequest,
  rawUid: string,
  overrides?: AdminHandlerDeps
): Promise<NextResponse> {
  try {
    const gate = await enforceAdminGate(req, overrides);
    if (!gate.ok) return gate.error;

    const uidParsed = firebaseUidParamSchema.safeParse(rawUid);
    if (!uidParsed.success) {
      return apiError(422, 'INVALID_UID', 'Invalid user identifier');
    }

    const bodyRes = await readJsonBody(req);
    if (!bodyRes.ok) {
      return apiError(400, 'INVALID_JSON', 'Request body must be valid JSON');
    }

    const parsed = adminUpdateStatusSchema.safeParse(bodyRes.data);
    if (!parsed.success) {
      return apiError(
        422,
        'VALIDATION_ERROR',
        parsed.error.issues[0]?.message ?? 'Invalid status payload'
      );
    }

    if (uidParsed.data === gate.admin.uid && parsed.data.disabled) {
      return apiError(400, 'CANNOT_BAN_SELF', 'You cannot ban your own administrator account');
    }

    // Never touch PostgreSQL for account ban/unban — emergency bans remain available even if DB is down
    const directory = overrides?.directory ?? createFirebaseAdminDirectory();
    const targetUser = await directory.getUser(uidParsed.data);
    if (!targetUser) {
      return apiError(404, 'USER_NOT_FOUND', 'Target user account does not exist');
    }

    const targetIsAdmin = isAdminDecodedToken({
      admin: targetUser.hasAdminClaim,
      email: targetUser.email,
      email_verified: targetUser.emailVerified,
    });
    if (targetIsAdmin && parsed.data.disabled) {
      return apiError(
        403,
        'CANNOT_BAN_ADMIN',
        'Demote administrator privileges before banning an admin account'
      );
    }

    const result = await directory.setUserDisabled(uidParsed.data, parsed.data.disabled);

    return privateJson({
      uid: result.uid,
      disabled: result.disabled,
    });
  } catch (err) {
    return handleAdminError(err);
  }
}
