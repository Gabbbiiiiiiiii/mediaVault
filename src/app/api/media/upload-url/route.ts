import type { NextRequest } from 'next/server';
import { handleUploadUrl } from '@/lib/media-handlers';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

export async function POST(req: NextRequest) {
  return handleUploadUrl(req);
}
