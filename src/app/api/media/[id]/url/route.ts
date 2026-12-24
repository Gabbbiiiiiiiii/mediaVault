import type { NextRequest } from 'next/server';
import { handleGetMediaUrl } from '@/lib/media-handlers';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

export async function GET(
  req: NextRequest,
  context: { params: Promise<{ id: string }> }
) {
  const { id } = await context.params;
  return handleGetMediaUrl(req, id);
}
