import type { NextRequest } from 'next/server';
import { handleResetPasswordVault } from '@/lib/password-handlers';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

export async function POST(req: NextRequest) {
  return handleResetPasswordVault(req);
}
