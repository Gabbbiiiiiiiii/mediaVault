import type { NextRequest } from 'next/server';
import { handleCompleteUpload } from '@/lib/media-handlers';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

export async function POST(req: NextRequest) {
  return handleCompleteUpload(req);
}
