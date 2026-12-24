import type { NextRequest } from 'next/server';
import { handleInitPasswordSetup } from '@/lib/password-handlers';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

export async function POST(req: NextRequest) {
  return handleInitPasswordSetup(req);
}
