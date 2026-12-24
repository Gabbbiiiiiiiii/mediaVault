import type { NextRequest } from 'next/server';
import { handleUpgradeVaultV1ToV2 } from '@/lib/password-handlers';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

export async function POST(req: NextRequest) {
  return handleUpgradeVaultV1ToV2(req);
}
