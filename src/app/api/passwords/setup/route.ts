import type { NextRequest } from 'next/server';
import { handleSetupPasswordVault } from '@/lib/password-handlers';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

export async function POST(req: NextRequest) {
  return handleSetupPasswordVault(req);
}
