import type { NextRequest } from 'next/server';
import { getFirebaseAdminAuth } from './firebase-admin';

export interface AuthenticatedUser {
  uid: string;
  email: string | null;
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

async function defaultVerifyToken(idToken: string): Promise<AuthenticatedUser> {
  const auth = getFirebaseAdminAuth();
  // checkRevoked = true rejects tokens from signed-out / disabled accounts.
  // Firebase Admin SDK pins RS256 and verifies signature, aud, iss, exp, and iat.
  const decoded = await auth.verifyIdToken(idToken, true);
  if (!decoded.uid || typeof decoded.uid !== 'string') {
    throw new AuthError('Invalid token subject');
  }
  return {
    uid: decoded.uid,
    email: typeof decoded.email === 'string' ? decoded.email : null,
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
    throw new AuthError('Invalid or expired authorization token');
  }
}
