import type { NextRequest } from 'next/server';
import { getFirebaseAdminAuth } from './firebase-admin';

export interface AuthenticatedUser {
  uid: string;
  email: string | null;
  isAdmin?: boolean;
  authTime?: number;
}

export class AuthError extends Error {
  readonly status: number;
  readonly code: string;

  constructor(message = 'Authentication required', status = 401, code = 'UNAUTHORIZED') {
    super(message);
    this.name = 'AuthError';
    this.status = status;
    this.code = code;
  }
}

export type TokenVerifier = (idToken: string) => Promise<AuthenticatedUser>;

/**
 * Parses server-only ADMIN_EMAILS allowlist (comma-separated, case-insensitive).
 * Fails closed to an empty set when unset.
 */
export function parseAdminEmails(raw = process.env.ADMIN_EMAILS): Set<string> {
  if (!raw) return new Set();
  return new Set(
    raw
      .split(',')
      .map((entry) => entry.trim().toLowerCase())
      .filter(Boolean)
  );
}

/**
 * Resolves admin status strictly from cryptographically verified Firebase token claims.
 * - Accepts explicit Firebase Custom Claim `admin === true`, OR
 * - Matches server-only `ADMIN_EMAILS` ONLY when `email_verified === true`.
 */
export function isAdminDecodedToken(decoded: {
  admin?: unknown;
  email?: unknown;
  email_verified?: unknown;
}): boolean {
  if (decoded.admin === true) return true;
  if (decoded.email_verified !== true || typeof decoded.email !== 'string') {
    return false;
  }
  const allowlist = parseAdminEmails();
  if (allowlist.size === 0) return false;
  return allowlist.has(decoded.email.trim().toLowerCase());
}

async function defaultVerifyToken(idToken: string): Promise<AuthenticatedUser> {
  const auth = getFirebaseAdminAuth();
  // checkRevoked = true rejects tokens from signed-out / disabled / banned accounts.
  // Firebase Admin SDK pins RS256 and verifies signature, aud, iss, exp, and iat.
  const decoded = await auth.verifyIdToken(idToken, true);
  if (!decoded.uid || typeof decoded.uid !== 'string') {
    throw new AuthError('Invalid token subject');
  }
  return {
    uid: decoded.uid,
    email: typeof decoded.email === 'string' ? decoded.email : null,
    isAdmin: isAdminDecodedToken(decoded),
    authTime: typeof decoded.auth_time === 'number' ? decoded.auth_time : undefined,
  };
}

/**
 * Extracts and verifies the Firebase ID token from Authorization: Bearer <token>.
 * Never trusts ambient cookies for API mutations (eliminates CSRF surface on /api/*).
 */
export async function requireAuth(
  req: NextRequest,
  verifier: TokenVerifier = defaultVerifyToken
): Promise<AuthenticatedUser> {
  const header = req.headers.get('authorization');
  if (!header || !header.startsWith('Bearer ')) {
    throw new AuthError('Missing Bearer authorization token');
  }

  const token = header.slice('Bearer '.length).trim();
  // Basic structural bound before calling crypto verification
  if (token.length < 20 || token.length > 8192 || token.split('.').length !== 3) {
    throw new AuthError('Malformed authorization token');
  }

  try {
    return await verifier(token);
  } catch (err) {
    if (err instanceof AuthError) throw err;
    const code =
      typeof err === 'object' && err !== null && 'code' in err
        ? String((err as { code?: unknown }).code)
        : '';
    // Only map Firebase token-rejection errors to 401; rethrow server/config outages as 500
    if (
      code.startsWith('auth/') &&
      code !== 'auth/internal-error' &&
      code !== 'auth/insufficient-permission'
    ) {
      throw new AuthError('Invalid or expired authorization token');
    }
    throw err;
  }
}

/**
 * Enforces both valid non-revoked authentication AND standard non-admin user role.
 * Strictly blocks administrator accounts from accessing User Vault APIs.
 */
export async function requireUser(
  req: NextRequest,
  verifier: TokenVerifier = defaultVerifyToken
): Promise<AuthenticatedUser & { isAdmin: false }> {
  const user = await requireAuth(req, verifier);
  if (user.isAdmin === true) {
    throw new AuthError(
      'Administrator accounts are restricted to the Admin Portal and cannot access the User Vault.',
      403,
      'ADMIN_ACCOUNT_RESTRICTED'
    );
  }
  return { ...user, isAdmin: false };
}

/**
 * Enforces both valid non-revoked authentication AND server-verified admin role.
 */
export async function requireAdmin(
  req: NextRequest,
  verifier: TokenVerifier = defaultVerifyToken
): Promise<AuthenticatedUser & { isAdmin: true }> {
  const user = await requireAuth(req, verifier);
  if (user.isAdmin !== true) {
    throw new AuthError('Administrator privileges required', 403, 'FORBIDDEN');
  }
  return { ...user, isAdmin: true };
}
