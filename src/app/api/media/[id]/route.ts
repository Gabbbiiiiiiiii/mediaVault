import type { NextRequest } from 'next/server';
import { handleMutateSingle } from '@/lib/media-handlers';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

export async function PATCH(
  req: NextRequest,
  context: { params: Promise<{ id: string }> }
) {
  const { id } = await context.params;
  return handleMutateSingle(req, id);
}
