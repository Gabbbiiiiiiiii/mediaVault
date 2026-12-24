export type BillingHealthStatus = 'free' | 'approaching' | 'billable';

export interface ServiceBillingMetric {
  id: 'r2_storage' | 'r2_class_a' | 'neon_storage' | 'firebase_auth' | 'upstash_redis' | 'vercel_hobby';
  provider: string;
  metricName: string;
  measurementKind: 'live' | 'estimated' | 'tier_limit';
  usedValue: number;
  freeLimitValue: number;
  unit: 'GB' | 'MB' | 'ops/mo' | 'MAU' | 'cmds/mo' | 'plan';
  utilizationPct: number;
  remainingDisplay: string;
  usageDisplay: string;
  freeTierDisplay: string;
  overageRateDisplay: string;
  estimatedMonthlyUsd: number;
  status: BillingHealthStatus;
  whenYouPay: string;
  dashboardUrl: string;
}

export interface SystemBillingReport {
  currency: 'USD';
  estimatedMonthlyUsd: number;
  maxQuotaExposureMonthlyUsd: number;
  overallStatus: BillingHealthStatus;
  nextPaymentTrigger: string;
  quotaOvercommitWarning: string | null;
  pricingAsOf: string;
  services: ServiceBillingMetric[];
}

export interface BillingMetricsInput {
  totalStoredBytes: number;
  totalAllocatedQuotaBytes: number;
  totalObjects: number;
  recentUploads30d: number;
  pgDatabaseSizeBytes: number;
  totalUsers: number;
  monthlyActiveUsers30d: number;
  usersTruncated?: boolean;
}

const BYTES_PER_MB = 1024 * 1024;
const BYTES_PER_GB = 1024 * 1024 * 1024;

// Upper bound safely below Number.MAX_SAFE_INTEGER / 1000 so multiplications and rounding never overflow
const MAX_SAFE_BYTES = 1e15 * BYTES_PER_GB; // 1e24 bytes (1 yottabyte) — still far below MAX_VALUE/1000
const MAX_SAFE_COUNT = 1e12; // 1 trillion objects/ops/users

// Published Free-Tier Thresholds & Pay-As-You-Go Rates (USD)
export const BILLING_CONSTANTS = {
  R2_FREE_STORAGE_GB: 10,
  R2_STORAGE_RATE_PER_GB: 0.015, // $0.015 / GB-month, $0 egress
  R2_FREE_CLASS_A_OPS: 1_000_000,
  R2_CLASS_A_RATE_PER_MILLION: 4.5,
  NEON_FREE_STORAGE_MB: 512, // 0.5 GB free tier
  NEON_STORAGE_RATE_PER_GB: 0.35, // Neon Launch storage overage
  FIREBASE_FREE_MAU: 50_000,
  FIREBASE_MAU_RATE: 0.0055,
  UPSTASH_FREE_COMMANDS: 500_000,
  UPSTASH_RATE_PER_100K: 0.2,
  VERCEL_PRO_MONTHLY: 20,
} as const;

function clampFiniteNonNegative(value: number, maxCap: number): number {
  if (typeof value !== 'number' || !Number.isFinite(value) || value <= 0) return 0;
  return Math.min(value, maxCap);
}

function round2(n: number): number {
  if (!Number.isFinite(n) || n <= 0) return 0;
  const capped = Math.min(n, 1e12);
  return Math.round(capped * 100) / 100;
}

function safePct(used: number, freeLimit: number): number {
  if (!Number.isFinite(used) || !Number.isFinite(freeLimit) || freeLimit <= 0 || used <= 0) {
    return 0;
  }
  return Math.min(999, round2((used / freeLimit) * 100));
}

function classifyStatus(used: number, freeLimit: number, overageUsd: number): BillingHealthStatus {
  if (overageUsd > 0 || used > freeLimit) return 'billable';
  if (freeLimit > 0 && used / freeLimit >= 0.75) return 'approaching';
  return 'free';
}

function formatGb(gb: number): string {
  const safe = clampFiniteNonNegative(gb, 1e12);
  if (safe < 0.01 && safe > 0) return `${(safe * 1024).toFixed(1)} MB`;
  return `${safe.toFixed(2)} GB`;
}

/**
 * Computes developer infrastructure billing metrics and free-tier headroom
 * across Cloudflare R2, Neon PostgreSQL, Firebase Auth, Upstash Redis, and Vercel.
 * Safely clamps non-finite, negative, or overflowing values without emitting NaN/Infinity.
 */
export function calculateSystemBilling(input: BillingMetricsInput): SystemBillingReport {
  const safeStoredBytes = clampFiniteNonNegative(input.totalStoredBytes, MAX_SAFE_BYTES);
  const safeAllocatedBytes = clampFiniteNonNegative(
    Math.max(input.totalAllocatedQuotaBytes, safeStoredBytes),
    MAX_SAFE_BYTES
  );
  const safeTotalObjects = Math.floor(clampFiniteNonNegative(input.totalObjects, MAX_SAFE_COUNT));
  const safeRecentUploads = Math.floor(clampFiniteNonNegative(input.recentUploads30d, MAX_SAFE_COUNT));
  const safePgBytes = clampFiniteNonNegative(input.pgDatabaseSizeBytes, MAX_SAFE_BYTES);
  const safeTotalUsers = Math.floor(clampFiniteNonNegative(input.totalUsers, MAX_SAFE_COUNT));
  const safeMau = Math.floor(clampFiniteNonNegative(input.monthlyActiveUsers30d, MAX_SAFE_COUNT));
  const usersTruncated = Boolean(input.usersTruncated);

  const storedGb = safeStoredBytes / BYTES_PER_GB;
  const allocatedGb = safeAllocatedBytes / BYTES_PER_GB;

  // 1. Cloudflare R2 Storage (non-pending Active + Archive + Trash bytes tracked in DB)
  const r2BillableGb = Math.max(0, storedGb - BILLING_CONSTANTS.R2_FREE_STORAGE_GB);
  const r2StorageUsd = round2(r2BillableGb * BILLING_CONSTANTS.R2_STORAGE_RATE_PER_GB);
  const r2StoragePct = safePct(storedGb, BILLING_CONSTANTS.R2_FREE_STORAGE_GB);
  const r2RemainingGb = Math.max(0, BILLING_CONSTANTS.R2_FREE_STORAGE_GB - storedGb);
  const r2StorageStatus = classifyStatus(storedGb, BILLING_CONSTANTS.R2_FREE_STORAGE_GB, r2StorageUsd);

  // Max worst-case R2 bill if every active user fills 100% of their assigned quota (+ stored bytes of disabled accounts)
  const maxExposureBillableGb = Math.max(0, allocatedGb - BILLING_CONSTANTS.R2_FREE_STORAGE_GB);
  const maxQuotaExposureMonthlyUsd = round2(
    maxExposureBillableGb * BILLING_CONSTANTS.R2_STORAGE_RATE_PER_GB
  );

  // 2. Cloudflare R2 Class A Operations (estimated ~3 write/head ops per completed upload)
  const estClassAOps = safeRecentUploads * 3;
  const r2BillableClassA = Math.max(0, estClassAOps - BILLING_CONSTANTS.R2_FREE_CLASS_A_OPS);
  const r2ClassAUsd = round2(
    (r2BillableClassA / 1_000_000) * BILLING_CONSTANTS.R2_CLASS_A_RATE_PER_MILLION
  );
  const r2ClassAPct = safePct(estClassAOps, BILLING_CONSTANTS.R2_FREE_CLASS_A_OPS);
  const r2ClassAStatus = classifyStatus(
    estClassAOps,
    BILLING_CONSTANTS.R2_FREE_CLASS_A_OPS,
    r2ClassAUsd
  );

  // 3. Neon PostgreSQL Storage (live pg_database_size)
  const neonMb = safePgBytes / BYTES_PER_MB;
  const neonOverageGb = Math.max(0, (neonMb - BILLING_CONSTANTS.NEON_FREE_STORAGE_MB) / 1024);
  const neonUsd = round2(neonOverageGb * BILLING_CONSTANTS.NEON_STORAGE_RATE_PER_GB);
  const neonPct = safePct(neonMb, BILLING_CONSTANTS.NEON_FREE_STORAGE_MB);
  const neonRemainingMb = Math.max(0, BILLING_CONSTANTS.NEON_FREE_STORAGE_MB - neonMb);
  const neonStatus = classifyStatus(neonMb, BILLING_CONSTANTS.NEON_FREE_STORAGE_MB, neonUsd);

  // 4. Firebase Auth MAU (live 30-day refresh/sign-in activity, downgraded to estimated if directory truncated)
  const firebaseBillableMau = Math.max(0, safeMau - BILLING_CONSTANTS.FIREBASE_FREE_MAU);
  const firebaseUsd = round2(firebaseBillableMau * BILLING_CONSTANTS.FIREBASE_MAU_RATE);
  const firebasePct = safePct(safeMau, BILLING_CONSTANTS.FIREBASE_FREE_MAU);
  const firebaseRemaining = Math.max(0, BILLING_CONSTANTS.FIREBASE_FREE_MAU - safeMau);
  const firebaseStatus = classifyStatus(safeMau, BILLING_CONSTANTS.FIREBASE_FREE_MAU, firebaseUsd);

  // 5. Upstash Redis Rate-Limit Commands (estimated heuristic from 30d completed uploads + MAU)
  const estRedisCmds = safeRecentUploads * 8 + safeMau * 40;
  const redisBillable = Math.max(0, estRedisCmds - BILLING_CONSTANTS.UPSTASH_FREE_COMMANDS);
  const redisUsd = round2((redisBillable / 100_000) * BILLING_CONSTANTS.UPSTASH_RATE_PER_100K);
  const redisPct = safePct(estRedisCmds, BILLING_CONSTANTS.UPSTASH_FREE_COMMANDS);
  const redisRemaining = Math.max(0, BILLING_CONSTANTS.UPSTASH_FREE_COMMANDS - estRedisCmds);
  const redisStatus = classifyStatus(estRedisCmds, BILLING_CONSTANTS.UPSTASH_FREE_COMMANDS, redisUsd);

  const services: ServiceBillingMetric[] = [
    {
      id: 'r2_storage',
      provider: 'Cloudflare R2',
      metricName: 'Object Storage (Active + Archive + Trash)',
      measurementKind: 'live',
      usedValue: round2(storedGb),
      freeLimitValue: BILLING_CONSTANTS.R2_FREE_STORAGE_GB,
      unit: 'GB',
      utilizationPct: r2StoragePct,
      remainingDisplay:
        r2RemainingGb > 0
          ? `${formatGb(r2RemainingGb)} free remaining`
          : `${formatGb(r2BillableGb)} over free tier`,
      usageDisplay: `${formatGb(storedGb)} (${safeTotalObjects.toLocaleString()} objects)`,
      freeTierDisplay: '10 GB / mo free · $0 egress',
      overageRateDisplay: '$0.015 / GB-month above 10 GB',
      estimatedMonthlyUsd: r2StorageUsd,
      status: r2StorageStatus,
      whenYouPay:
        'Cloudflare bills $0.015/GB-month once stored bytes (Active + Archive + Trash; excludes tiny thumbnails) exceed 10 GB. Egress is always $0.',
      dashboardUrl: 'https://dash.cloudflare.com',
    },
    {
      id: 'r2_class_a',
      provider: 'Cloudflare R2',
      metricName: 'Class A Operations (Uploads / Writes)',
      measurementKind: 'estimated',
      usedValue: estClassAOps,
      freeLimitValue: BILLING_CONSTANTS.R2_FREE_CLASS_A_OPS,
      unit: 'ops/mo',
      utilizationPct: r2ClassAPct,
      remainingDisplay: `${Math.max(0, BILLING_CONSTANTS.R2_FREE_CLASS_A_OPS - estClassAOps).toLocaleString()} ops remaining`,
      usageDisplay: `~${estClassAOps.toLocaleString()} est. ops (30d)`,
      freeTierDisplay: '1,000,000 Class A ops / mo free',
      overageRateDisplay: '$4.50 / million ops above 1M',
      estimatedMonthlyUsd: r2ClassAUsd,
      status: r2ClassAStatus,
      whenYouPay:
        'Estimated from completed uploads. Cloudflare bills only if monthly PUT/List operations exceed 1,000,000 (Class B reads have 10M/mo free).',
      dashboardUrl: 'https://dash.cloudflare.com',
    },
    {
      id: 'neon_storage',
      provider: 'Neon PostgreSQL',
      metricName: 'Metadata Database Storage',
      measurementKind: 'live',
      usedValue: round2(neonMb),
      freeLimitValue: BILLING_CONSTANTS.NEON_FREE_STORAGE_MB,
      unit: 'MB',
      utilizationPct: neonPct,
      remainingDisplay:
        neonRemainingMb > 0
          ? `${neonRemainingMb.toFixed(1)} MB free remaining`
          : 'Exceeds 512 MB free tier',
      usageDisplay: `${neonMb.toFixed(1)} MB live DB size`,
      freeTierDisplay: '512 MB storage · 100 CU-hrs / mo free',
      overageRateDisplay: 'Launch plan ~$0.35/GB-mo + $0.106/CU-hr',
      estimatedMonthlyUsd: neonUsd,
      status: neonStatus,
      whenYouPay:
        'Upgrade to Neon Launch when metadata DB exceeds 512 MB (~350K–500K media rows) or compute exceeds 100 CU-hours/mo.',
      dashboardUrl: 'https://console.neon.tech',
    },
    {
      id: 'firebase_auth',
      provider: 'Firebase Auth',
      metricName: 'Google Sign-In Monthly Active Users',
      measurementKind: usersTruncated ? 'estimated' : 'live',
      usedValue: safeMau,
      freeLimitValue: BILLING_CONSTANTS.FIREBASE_FREE_MAU,
      unit: 'MAU',
      utilizationPct: firebasePct,
      remainingDisplay: `${firebaseRemaining.toLocaleString()} MAU free remaining`,
      usageDisplay: usersTruncated
        ? `${safeMau.toLocaleString()}+ active (30d · directory truncated at 5,000)`
        : `${safeMau.toLocaleString()} active (30d) / ${safeTotalUsers.toLocaleString()} total`,
      freeTierDisplay: '50,000 MAU / mo free (Spark)',
      overageRateDisplay: '$0.0055 / MAU above 50,000',
      estimatedMonthlyUsd: firebaseUsd,
      status: firebaseStatus,
      whenYouPay:
        'Google SSO is free up to 50,000 Monthly Active Users (interactive sign-ins or token refreshes) per month.',
      dashboardUrl: 'https://console.firebase.google.com',
    },
    {
      id: 'upstash_redis',
      provider: 'Upstash Redis',
      metricName: 'Distributed Rate-Limit Commands',
      measurementKind: 'estimated',
      usedValue: estRedisCmds,
      freeLimitValue: BILLING_CONSTANTS.UPSTASH_FREE_COMMANDS,
      unit: 'cmds/mo',
      utilizationPct: redisPct,
      remainingDisplay: `~${redisRemaining.toLocaleString()} cmds free remaining`,
      usageDisplay: `~${estRedisCmds.toLocaleString()} est. cmds (30d)`,
      freeTierDisplay: '500,000 commands / mo free',
      overageRateDisplay: '$0.20 / 100K commands (Pay-as-you-go)',
      estimatedMonthlyUsd: redisUsd,
      status: redisStatus,
      whenYouPay:
        'Estimated from recent activity (verify exact command count in Upstash/Vercel dashboard). Free plan caps at 500K Redis commands/month.',
      dashboardUrl: 'https://vercel.com/dashboard',
    },
    {
      id: 'vercel_hobby',
      provider: 'Vercel Hosting',
      metricName: 'Hobby Plan (Functions & Data Transfer)',
      measurementKind: 'tier_limit',
      usedValue: 0,
      freeLimitValue: 100,
      unit: 'plan',
      utilizationPct: 0,
      remainingDisplay: '100 GB transfer · 1M invocations / mo',
      usageDisplay: 'Hobby ($0/mo · direct R2 saves transfer)',
      freeTierDisplay: 'Hobby Free (personal / non-commercial)',
      overageRateDisplay: 'Pro plan $20 / month when scaling or commercial',
      estimatedMonthlyUsd: 0,
      status: 'free',
      whenYouPay:
        'Media uploads/downloads stream straight to Cloudflare R2 (bypassing Vercel bandwidth). Upgrade to Vercel Pro ($20/mo) for commercial apps or >100 GB/1M invocations.',
      dashboardUrl: 'https://vercel.com/dashboard',
    },
  ];

  const estimatedMonthlyUsd = round2(
    services.reduce((sum, s) => sum + s.estimatedMonthlyUsd, 0)
  );

  const liveBillable = services.filter(
    (s) => s.measurementKind === 'live' && s.status === 'billable'
  );
  const estBillable = services.filter(
    (s) => s.measurementKind === 'estimated' && s.status === 'billable'
  );
  const hasAnyBillable = liveBillable.length > 0 || estBillable.length > 0;
  const hasApproaching = services.some((s) => s.status === 'approaching');
  const overallStatus: BillingHealthStatus = hasAnyBillable
    ? 'billable'
    : hasApproaching
      ? 'approaching'
      : 'free';

  const metered = services.filter((s) => s.measurementKind !== 'tier_limit');
  const highest = [...metered].sort((a, b) => b.utilizationPct - a.utilizationPct)[0];

  let nextPaymentTrigger: string;
  if (liveBillable.length > 0) {
    const names = liveBillable.map((s) => `${s.provider} (${s.metricName})`).join(', ');
    nextPaymentTrigger = `Live usage exceeds Free Tier on ${names}. Estimated developer bill is $${estimatedMonthlyUsd.toFixed(2)}/month.`;
  } else if (estBillable.length > 0) {
    const names = estBillable.map((s) => `${s.provider} (${s.metricName})`).join(', ');
    nextPaymentTrigger = `Estimated activity exceeds Free Tier on ${names} (~$${estimatedMonthlyUsd.toFixed(2)}/month). Check provider consoles for exact metered counters.`;
  } else if (hasApproaching && highest) {
    nextPaymentTrigger = `${highest.provider} (${highest.metricName}) is at ${highest.utilizationPct}% of its free tier (${highest.remainingDisplay}).`;
  } else {
    nextPaymentTrigger = `All services are comfortably within Free Tiers ($0.00/mo). Cloudflare R2 has ${formatGb(r2RemainingGb)} remaining before $0.015/GB-mo billing begins.`;
  }

  let quotaOvercommitWarning: string | null = null;
  if (allocatedGb > BILLING_CONSTANTS.R2_FREE_STORAGE_GB) {
    quotaOvercommitWarning = `Promised user quotas (+ stored bytes of banned accounts) total ${formatGb(allocatedGb)}, exceeding R2's 10 GB free tier. If users fill 100% of their vaults, R2 storage would cost ~$${maxQuotaExposureMonthlyUsd.toFixed(2)}/mo. Lower per-user quotas below to cap spend.`;
  }

  return {
    currency: 'USD',
    estimatedMonthlyUsd,
    maxQuotaExposureMonthlyUsd,
    overallStatus,
    nextPaymentTrigger,
    quotaOvercommitWarning,
    pricingAsOf: '2026 published provider free tiers (USD)',
    services,
  };
}
