import type { NextRequest } from 'next/server';
import { handleMutateBatch } from '@/lib/media-handlers';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

export async function PATCH(req: NextRequest) {
  return handleMutateBatch(req);
}
