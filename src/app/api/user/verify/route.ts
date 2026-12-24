import type { NextRequest } from 'next/server';
import { handleUserVerify } from '@/lib/admin-handlers';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

export async function GET(req: NextRequest) {
  return handleUserVerify(req);
}
