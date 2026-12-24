import type { NextRequest } from 'next/server';
import { handleListMedia } from '@/lib/media-handlers';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

export async function GET(req: NextRequest) {
  return handleListMedia(req);
}
