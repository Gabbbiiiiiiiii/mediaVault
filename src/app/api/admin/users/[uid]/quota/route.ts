import type { NextRequest } from 'next/server';
import { handleAdminUpdateUserQuota } from '@/lib/admin-handlers';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

export async function PATCH(
  req: NextRequest,
  context: { params: Promise<{ uid: string }> }
) {
  const { uid } = await context.params;
  return handleAdminUpdateUserQuota(req, uid);
}
