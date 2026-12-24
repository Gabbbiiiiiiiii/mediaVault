import { NextRequest } from 'next/server';
import { beforeEach, describe, expect, it } from 'vitest';
import {
  handleAdminUpdateUserQuota,
  handleAdminUpdateUserStatus,
  handleAdminVerify,
  handleGetAdminOverview,
  handleGetAuthMe,
  type AdminAuthDirectory,
  type AdminHandlerDeps,
  type DirectoryUserRecord,
} from '../admin-handlers';
import { AuthError, isAdminDecodedToken, type TokenVerifier } from '../auth';
import { calculateSystemBilling } from '../billing';
import type { AdminRepository, AdminUserStorageAggregate } from '../media-repo';
import { resetDevRateLimits } from '../rate-limit';

const ADMIN_TOKEN = 'adminaaaaaaaaaaaaaaa.bbbbbbbbbbbbbbbbbbbb.cccccccccccccccccccc';
const USER_TOKEN = 'useraaaaaaaaaaaaaaaa.bbbbbbbbbbbbbbbbbbbb.cccccccccccccccccccc';

const mockVerifyToken: TokenVerifier = async (token) => {
  if (token === ADMIN_TOKEN) {
    return { uid: 'uid_admin', email: 'boss@example.com', isAdmin: true };
  }
  if (token === USER_TOKEN) {
    return { uid: 'uid_alice', email: 'alice@example.com', isAdmin: false };
  }
  throw new AuthError('Invalid token');
};

function createAdminHarness() {
  const users = new Map<string, DirectoryUserRecord>([
    [
      'uid_admin',
      {
        uid: 'uid_admin',
        email: 'boss@example.com',
        displayName: 'Admin Owner',
        disabled: false,
        emailVerified: true,
        hasAdminClaim: true,
        createdAt: '2026-12-01T00:00:00.000Z',
        lastSignInAt: new Date().toISOString(),
      },
    ],
    [
      'uid_alice',
      {
        uid: 'uid_alice',
        email: 'alice@example.com',
        displayName: 'Alice',
        disabled: false,
        emailVerified: true,
        hasAdminClaim: false,
        createdAt: '2026-12-10T00:00:00.000Z',
        lastSignInAt: new Date().toISOString(),
      },
    ],
  ]);

  const quotas = new Map<string, AdminUserStorageAggregate>([
    [
      'uid_alice',
      {
        userId: 'uid_alice',
        usedBytes: 2_147_483_648, // 2 GB
        quotaBytes: 10_737_418_240, // 10 GB
        storedBytes: 2_147_483_648,
        countsByStatus: { pending: 0, active: 14, archived: 2, deleted: 1 },
      },
    ],
  ]);

  const revokedUids: string[] = [];

  const adminRepo: AdminRepository = {
    async getSystemAggregateMetrics() {
      return {
        totalStoredBytes: 2_147_483_648,
        bytesByStatus: {
          pending: 0,
          active: 1_800_000_000,
          archived: 247_483_648,
          deleted: 100_000_000,
        },
        countsByStatus: { pending: 0, active: 14, archived: 2, deleted: 1 },
        countsByCategory: { image: 12, video: 3, file: 2 },
        totalMediaItems: 17,
        totalThumbnails: 12,
        recentUploads30d: 17,
        pgDatabaseSizeBytes: 18 * 1024 * 1024, // 18 MB
      };
    },
    async listUserStorageAggregates() {
      return Array.from(quotas.values());
    },
    async setUserQuotaBytes(targetUserId, quotaBytes) {
      const existing = quotas.get(targetUserId) ?? {
        userId: targetUserId,
        usedBytes: 0,
        quotaBytes,
        storedBytes: 0,
        countsByStatus: { pending: 0, active: 0, archived: 0, deleted: 0 },
      };
      existing.quotaBytes = quotaBytes;
      quotas.set(targetUserId, existing);
      return {
        userId: targetUserId,
        usedBytes: existing.usedBytes,
        quotaBytes: existing.quotaBytes,
      };
    },
  };

  const directory: AdminAuthDirectory = {
    async listAllUsers() {
      return { users: Array.from(users.values()), truncated: false };
    },
    async getUser(uid) {
      return users.get(uid) ?? null;
    },
    async setUserDisabled(uid, disabled) {
      const existing = users.get(uid);
      if (!existing) throw new Error('not found');
      existing.disabled = disabled;
      if (disabled) revokedUids.push(uid);
      return { uid, disabled };
    },
  };

  const deps: AdminHandlerDeps = {
    verifyToken: mockVerifyToken,
    adminRepo,
    directory,
  };

  return { deps, users, quotas, revokedUids };
}

describe('Admin RBAC, Privacy Isolation & Developer Billing Engine', () => {
  beforeEach(() => {
    resetDevRateLimits();
  });

  it('rejects unverified emails matching ADMIN_EMAILS and honors verified email or custom admin claim', () => {
    const prev = process.env.ADMIN_EMAILS;
    try {
      process.env.ADMIN_EMAILS = 'Boss@Example.com, second@example.com';

      // Unverified email MUST fail closed even if email string matches ADMIN_EMAILS
      expect(
        isAdminDecodedToken({ email: 'boss@example.com', email_verified: false, admin: false })
      ).toBe(false);

      // Verified email matching allowlist passes (case-insensitive)
      expect(
        isAdminDecodedToken({ email: 'boss@example.com', email_verified: true })
      ).toBe(true);

      // Explicit Firebase custom claim passes
      expect(
        isAdminDecodedToken({ email: 'other@example.com', email_verified: false, admin: true })
      ).toBe(true);

      // Non-admin verified user fails closed
      expect(
        isAdminDecodedToken({ email: 'alice@example.com', email_verified: true })
      ).toBe(false);
    } finally {
      if (prev === undefined) delete process.env.ADMIN_EMAILS;
      else process.env.ADMIN_EMAILS = prev;
    }
  });

  it('blocks non-admins (403) and unauthenticated callers (401) across all admin endpoints', async () => {
    const { deps } = createAdminHarness();

    // Unauthenticated -> 401
    const unauthRes = await handleGetAdminOverview(
      new NextRequest('http://localhost:3000/api/admin/overview'),
      deps
    );
    expect(unauthRes.status).toBe(401);

    // Non-admin -> 403 on overview, quota, and ban
    const overviewRes = await handleGetAdminOverview(
      new NextRequest('http://localhost:3000/api/admin/overview', {
        headers: { Authorization: `Bearer ${USER_TOKEN}` },
      }),
      deps
    );
    expect(overviewRes.status).toBe(403);

    const quotaRes = await handleAdminUpdateUserQuota(
      new NextRequest('http://localhost:3000/api/admin/users/uid_alice/quota', {
        method: 'PATCH',
        headers: { Authorization: `Bearer ${USER_TOKEN}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ quotaBytes: 5_368_709_120 }),
      }),
      'uid_alice',
      deps
    );
    expect(quotaRes.status).toBe(403);

    const banRes = await handleAdminUpdateUserStatus(
      new NextRequest('http://localhost:3000/api/admin/users/uid_admin/status', {
        method: 'PATCH',
        headers: { Authorization: `Bearer ${USER_TOKEN}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ disabled: true }),
      }),
      'uid_admin',
      deps
    );
    expect(banRes.status).toBe(403);

    // /api/auth/me accurately reflects role without leaking privilege
    const meUser = await handleGetAuthMe(
      new NextRequest('http://localhost:3000/api/auth/me', {
        headers: { Authorization: `Bearer ${USER_TOKEN}` },
      }),
      deps
    );
    expect(meUser.status).toBe(200);
    expect(await meUser.json()).toEqual({
      uid: 'uid_alice',
      email: 'alice@example.com',
      isAdmin: false,
    });
  });

  it('allows verified admin to view aggregates (without private file data), edit quota, and ban non-self users', async () => {
    const { deps, revokedUids, quotas } = createAdminHarness();

    const overviewRes = await handleGetAdminOverview(
      new NextRequest('http://localhost:3000/api/admin/overview', {
        headers: { Authorization: `Bearer ${ADMIN_TOKEN}` },
      }),
      deps
    );
    expect(overviewRes.status).toBe(200);
    expect(overviewRes.headers.get('cache-control')).toContain('private, no-store');

    const rawText = await overviewRes.text();
    // Privacy invariant: response never contains R2 keys or user filenames
    expect(rawText).not.toContain('r2Key');
    expect(rawText).not.toContain('thumbR2Key');
    expect(rawText).not.toContain('originalName');

    const body = JSON.parse(rawText) as {
      summary: { totalUsers: number; totalStoredBytes: number };
      billing: { estimatedMonthlyUsd: number; quotaOvercommitWarning: string | null };
    };
    expect(body.summary.totalUsers).toBe(2);
    expect(body.summary.totalStoredBytes).toBe(2_147_483_648);
    expect(body.billing.estimatedMonthlyUsd).toBe(0);
    // 2 active users * 10 GB = 20 GB promised > 10 GB R2 free tier -> triggers overcommit warning
    expect(body.billing.quotaOvercommitWarning).toBeTruthy();

    // Update Alice's quota to 5 GB
    const quotaRes = await handleAdminUpdateUserQuota(
      new NextRequest('http://localhost:3000/api/admin/users/uid_alice/quota', {
        method: 'PATCH',
        headers: { Authorization: `Bearer ${ADMIN_TOKEN}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ quotaBytes: 5_368_709_120 }),
      }),
      'uid_alice',
      deps
    );
    expect(quotaRes.status).toBe(200);
    expect(quotas.get('uid_alice')?.quotaBytes).toBe(5_368_709_120);
    // usedBytes remains untouched
    expect(quotas.get('uid_alice')?.usedBytes).toBe(2_147_483_648);

    // Mass-assignment attempt trying to overwrite usedBytes is rejected (422)
    const massAssignRes = await handleAdminUpdateUserQuota(
      new NextRequest('http://localhost:3000/api/admin/users/uid_alice/quota', {
        method: 'PATCH',
        headers: { Authorization: `Bearer ${ADMIN_TOKEN}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ quotaBytes: 5_368_709_120, usedBytes: 0 }),
      }),
      'uid_alice',
      deps
    );
    expect(massAssignRes.status).toBe(422);

    // Admin cannot ban themselves (400 CANNOT_BAN_SELF)
    const selfBanRes = await handleAdminUpdateUserStatus(
      new NextRequest('http://localhost:3000/api/admin/users/uid_admin/status', {
        method: 'PATCH',
        headers: { Authorization: `Bearer ${ADMIN_TOKEN}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ disabled: true }),
      }),
      'uid_admin',
      deps
    );
    expect(selfBanRes.status).toBe(400);

    // Admin can ban Alice -> disables account and revokes active tokens
    const banAliceRes = await handleAdminUpdateUserStatus(
      new NextRequest('http://localhost:3000/api/admin/users/uid_alice/status', {
        method: 'PATCH',
        headers: { Authorization: `Bearer ${ADMIN_TOKEN}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ disabled: true }),
      }),
      'uid_alice',
      deps
    );
    expect(banAliceRes.status).toBe(200);
    expect(revokedUids).toEqual(['uid_alice']);
  });

  it('calculates developer free-tier headroom and exact overage billing accurately', () => {
    const GB = 1024 * 1024 * 1024;
    const MB = 1024 * 1024;

    // 110 GB stored -> 100 GB billable above 10 GB free -> $1.50/mo on Cloudflare R2
    const report = calculateSystemBilling({
      totalStoredBytes: 110 * GB,
      totalAllocatedQuotaBytes: 200 * GB,
      totalObjects: 12_000,
      recentUploads30d: 400,
      pgDatabaseSizeBytes: 420 * MB, // 82% of 512 MB Neon free -> approaching
      totalUsers: 20,
      monthlyActiveUsers30d: 18,
    });

    expect(report.overallStatus).toBe('billable');
    expect(report.estimatedMonthlyUsd).toBe(1.5);
    expect(report.maxQuotaExposureMonthlyUsd).toBe(2.85); // (200 - 10) * 0.015
    const r2 = report.services.find((s) => s.id === 'r2_storage');
    const neon = report.services.find((s) => s.id === 'neon_storage');
    expect(r2?.status).toBe('billable');
    expect(r2?.estimatedMonthlyUsd).toBe(1.5);
    expect(neon?.status).toBe('approaching');

    // Edge cases: NaN, negative, Infinity, and Number.MAX_VALUE never emit NaN/Infinity
    const weird = calculateSystemBilling({
      totalStoredBytes: Number.NaN,
      totalAllocatedQuotaBytes: -500,
      totalObjects: -10,
      recentUploads30d: Number.MAX_VALUE,
      pgDatabaseSizeBytes: Number.POSITIVE_INFINITY,
      totalUsers: -3,
      monthlyActiveUsers30d: Number.NaN,
    });
    const serialized = JSON.stringify(weird);
    expect(serialized).not.toContain('NaN');
    expect(serialized).not.toContain('Infinity');
    expect(Number.isFinite(weird.estimatedMonthlyUsd)).toBe(true);
    expect(Number.isFinite(weird.maxQuotaExposureMonthlyUsd)).toBe(true);
  });

  it('enforces lazy DB init on 401/403, blocks banning other admins, throttles non-admins, and handles truncation safely', async () => {
    const prevDbUrl = process.env.DATABASE_URL;
    try {
      // Missing DATABASE_URL must NOT turn unauthenticated/non-admin requests into 500
      delete process.env.DATABASE_URL;
      const unauthRes = await handleGetAdminOverview(
        new NextRequest('http://localhost:3000/api/admin/overview'),
        { verifyToken: mockVerifyToken }
      );
      expect(unauthRes.status).toBe(401);

      const nonAdminRes = await handleAdminUpdateUserStatus(
        new NextRequest('http://localhost:3000/api/admin/users/uid_alice/status', {
          method: 'PATCH',
          headers: { Authorization: `Bearer ${USER_TOKEN}`, 'Content-Type': 'application/json' },
          body: JSON.stringify({ disabled: true }),
        }),
        'uid_alice',
        { verifyToken: mockVerifyToken }
      );
      expect(nonAdminRes.status).toBe(403);
    } finally {
      if (prevDbUrl) process.env.DATABASE_URL = prevDbUrl;
    }

    // Non-admin hammering /api/admin/verify or /api/admin/overview hits 15-min lockout (429 after 10 denied attempts)
    const { deps, users } = createAdminHarness();
    const verifyAdminOk = await handleAdminVerify(
      new NextRequest('http://localhost:3000/api/admin/verify', {
        headers: { Authorization: `Bearer ${ADMIN_TOKEN}` },
      }),
      deps
    );
    expect(verifyAdminOk.status).toBe(200);
    expect(await verifyAdminOk.json()).toEqual({
      verified: true,
      uid: 'uid_admin',
      email: 'boss@example.com',
    });

    const verifyUnauth = await handleAdminVerify(
      new NextRequest('http://localhost:3000/api/admin/verify'),
      deps
    );
    expect(verifyUnauth.status).toBe(401);

    let lastStatus = 403;
    for (let i = 0; i < 11; i++) {
      const res = await handleAdminVerify(
        new NextRequest('http://localhost:3000/api/admin/verify', {
          headers: { Authorization: `Bearer ${USER_TOKEN}` },
        }),
        deps
      );
      lastStatus = res.status;
    }
    expect(lastStatus).toBe(429);

    // Admin cannot ban another admin account (403 CANNOT_BAN_ADMIN)
    resetDevRateLimits();
    users.set('uid_admin_2', {
      uid: 'uid_admin_2',
      email: 'co-admin@example.com',
      displayName: 'Co-Admin',
      disabled: false,
      emailVerified: true,
      hasAdminClaim: true,
      createdAt: '2026-12-05T00:00:00.000Z',
      lastSignInAt: '2026-01-01T00:00:00.000Z',
      lastRefreshAt: new Date().toISOString(),
    });
    const banOtherAdmin = await handleAdminUpdateUserStatus(
      new NextRequest('http://localhost:3000/api/admin/users/uid_admin_2/status', {
        method: 'PATCH',
        headers: { Authorization: `Bearer ${ADMIN_TOKEN}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ disabled: true }),
      }),
      'uid_admin_2',
      deps
    );
    expect(banOtherAdmin.status).toBe(403);

    // Truncated directory must NOT mark unseen DB users as orphaned/disabled and downgrades MAU to estimated
    const truncRes = await handleGetAdminOverview(
      new NextRequest('http://localhost:3000/api/admin/overview', {
        headers: { Authorization: `Bearer ${ADMIN_TOKEN}` },
      }),
      {
        ...deps,
        directory: {
          ...deps.directory!,
          async listAllUsers() {
            return {
              users: [users.get('uid_admin')!, users.get('uid_admin_2')!],
              truncated: true,
            };
          },
        },
      }
    );
    expect(truncRes.status).toBe(200);
    const truncBody = (await truncRes.json()) as {
      usersTruncated: boolean;
      summary: { monthlyActiveUsers30d: number };
      billing: { services: { id: string; measurementKind: string }[] };
      users: { uid: string; disabled: boolean }[];
    };
    expect(truncBody.usersTruncated).toBe(true);
    // uid_alice is in DB but not in truncated directory -> must NOT be falsely listed as orphaned/disabled
    expect(truncBody.users.find((u) => u.uid === 'uid_alice')).toBeUndefined();
    // uid_admin_2 signed in >30d ago but refreshed today -> counted in MAU!
    expect(truncBody.summary.monthlyActiveUsers30d).toBe(2);
    const fbSvc = truncBody.billing.services.find((s) => s.id === 'firebase_auth');
    expect(fbSvc?.measurementKind).toBe('estimated');
  });
});
