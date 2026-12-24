import { Ratelimit } from '@upstash/ratelimit';
import { Redis } from '@upstash/redis';

export type RateLimitTier =
  | 'uploadUrl'
  | 'complete'
  | 'previewUrl'
  | 'mutate'
  | 'list'
  | 'authMe'
  | 'userPreAuth'
  | 'adminPreAuth'
  | 'adminDenied'
  | 'admin'
  | 'passwordPreAuth'
  | 'passwordRead'
  | 'passwordMutate'
  | 'passwordReset'
  | 'passwordRecoveryChallenge'
  | 'passwordRecoveryDaily'
  | 'passwordRecoveryComplete';

export interface RateLimitResult {
  allowed: boolean;
  limit: number;
  remaining: number;
  resetMs: number;
}

interface TierConfig {
  requests: number;
  windowSeconds: number;
}

const TIER_CONFIGS: Record<RateLimitTier, TierConfig> = {
  uploadUrl: { requests: 30, windowSeconds: 60 },
  complete: { requests: 40, windowSeconds: 60 },
  previewUrl: { requests: 120, windowSeconds: 60 },
  mutate: { requests: 40, windowSeconds: 60 },
  list: { requests: 120, windowSeconds: 60 },
  authMe: { requests: 120, windowSeconds: 60 },
  userPreAuth: { requests: 180, windowSeconds: 60 },
  adminPreAuth: { requests: 30, windowSeconds: 60 },
  adminDenied: { requests: 10, windowSeconds: 900 },
  admin: { requests: 60, windowSeconds: 60 },
  passwordPreAuth: { requests: 120, windowSeconds: 60 },
  passwordRead: { requests: 60, windowSeconds: 60 },
  passwordMutate: { requests: 30, windowSeconds: 60 },
  passwordReset: { requests: 5, windowSeconds: 900 },
  passwordRecoveryChallenge: { requests: 5, windowSeconds: 900 },
  passwordRecoveryDaily: { requests: 15, windowSeconds: 86_400 },
  passwordRecoveryComplete: { requests: 10, windowSeconds: 900 },
};

let sharedRedis: Redis | null = null;
const upstashLimiters = new Map<RateLimitTier, Ratelimit>();
const upstashEphemeralCache = new Map<string, number>();
const devBuckets = new Map<string, { count: number; resetAt: number }>();

function getUpstashLimiter(tier: RateLimitTier): Ratelimit | null {
  const url = process.env.UPSTASH_REDIS_REST_URL || process.env.KV_REST_API_URL;
  const token = process.env.UPSTASH_REDIS_REST_TOKEN || process.env.KV_REST_API_TOKEN;

  if (!url || !token) {
    if (process.env.NODE_ENV === 'production') {
      throw new Error(
        'Distributed rate limiting requires UPSTASH_REDIS_REST_URL/UPSTASH_REDIS_REST_TOKEN (or KV_REST_API_URL/KV_REST_API_TOKEN) in production'
      );
    }
    return null;
  }

  let limiter = upstashLimiters.get(tier);
  if (!limiter) {
    const cfg = TIER_CONFIGS[tier];
    if (!sharedRedis) {
      sharedRedis = new Redis({ url, token });
    }
    limiter = new Ratelimit({
      redis: sharedRedis,
      limiter: Ratelimit.slidingWindow(cfg.requests, `${cfg.windowSeconds} s`),
      prefix: `mediavault:rl:${tier}`,
      ephemeralCache: upstashEphemeralCache,
      analytics: false,
    });
    upstashLimiters.set(tier, limiter);
  }
  return limiter;
}

/**
 * Distributed rate limiter keyed on a server-trusted identifier (verified uid or edge-pinned IP).
 * Fails fast in production if Redis is not configured so per-instance memory counters never ship.
 */
export async function checkRateLimit(
  tier: RateLimitTier,
  trustedKey: string
): Promise<RateLimitResult> {
  const cfg = TIER_CONFIGS[tier];
  const distributed = getUpstashLimiter(tier);

  if (distributed) {
    const res = await distributed.limit(trustedKey);
    return {
      allowed: res.success,
      limit: res.limit,
      remaining: res.remaining,
      resetMs: res.reset,
    };
  }

  // Local development / test fallback only (guarded above for production)
  const now = Date.now();
  const bucketKey = `${tier}:${trustedKey}`;
  const existing = devBuckets.get(bucketKey);

  if (!existing || now >= existing.resetAt) {
    const resetAt = now + cfg.windowSeconds * 1000;
    devBuckets.set(bucketKey, { count: 1, resetAt });
    return {
      allowed: true,
      limit: cfg.requests,
      remaining: cfg.requests - 1,
      resetMs: resetAt,
    };
  }

  if (existing.count >= cfg.requests) {
    return {
      allowed: false,
      limit: cfg.requests,
      remaining: 0,
      resetMs: existing.resetAt,
    };
  }

  existing.count += 1;
  return {
    allowed: true,
    limit: cfg.requests,
    remaining: Math.max(0, cfg.requests - existing.count),
    resetMs: existing.resetAt,
  };
}

export function resetDevRateLimits(): void {
  devBuckets.clear();
}

export function rateLimitHeaders(res: RateLimitResult): Record<string, string> {
  const retryAfterSec = Math.max(1, Math.ceil((res.resetMs - Date.now()) / 1000));
  return {
    'X-RateLimit-Limit': String(res.limit),
    'X-RateLimit-Remaining': String(res.remaining),
    'Retry-After': String(retryAfterSec),
  };
}
