import type { NextRequest } from 'next/server';
import { handleAbortPendingUpload } from '@/lib/media-handlers';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

export async function DELETE(
  req: NextRequest,
  context: { params: Promise<{ id: string }> }
) {
  const { id } = await context.params;
  return handleAbortPendingUpload(req, id);
}
