import type { NextRequest } from 'next/server';
import { handleGetRecoveryMeta } from '@/lib/password-handlers';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

export async function GET(req: NextRequest) {
  return handleGetRecoveryMeta(req);
}
