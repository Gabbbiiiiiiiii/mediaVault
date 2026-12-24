import { NextResponse, type NextRequest } from 'next/server';

export const PRIVATE_NO_STORE_HEADERS: Record<string, string> = {
  'Cache-Control': 'private, no-store, max-age=0',
  Pragma: 'no-cache',
  Vary: 'Authorization',
  'X-Content-Type-Options': 'nosniff',
};

export function privateJson<T>(
  data: T,
  init?: { status?: number; headers?: Record<string, string> }
): NextResponse<T> {
  return NextResponse.json(data, {
    status: init?.status ?? 200,
    headers: {
      ...PRIVATE_NO_STORE_HEADERS,
      ...(init?.headers ?? {}),
    },
  });
}

export function apiError(
  status: number,
  code: string,
  message: string,
  extraHeaders?: Record<string, string>
): NextResponse {
  return privateJson(
    {
      error: {
        code,
        message,
      },
    },
    { status, headers: extraHeaders }
  );
}

/**
 * Resolves a trusted client IP from edge-pinned proxy headers only.
 * On Vercel, `x-vercel-forwarded-for` and `x-real-ip` are edge-overwritten;
 * `cf-connecting-ip` is ONLY trusted when explicitly configured behind Cloudflare
 * (`TRUST_CF_IP_HEADER=true`) so callers hitting `.vercel.app` directly cannot spoof it.
 */
export function getTrustedClientIp(req: NextRequest): string {
  if (process.env.TRUST_CF_IP_HEADER === 'true') {
    const cfIp = req.headers.get('cf-connecting-ip')?.trim();
    if (cfIp) return cfIp;
  }

  const vercelIp = req.headers.get('x-vercel-forwarded-for')?.split(',')[0]?.trim();
  if (vercelIp) return vercelIp;

  const realIp = req.headers.get('x-real-ip')?.trim();
  if (realIp) return realIp;

  return 'unknown';
}
