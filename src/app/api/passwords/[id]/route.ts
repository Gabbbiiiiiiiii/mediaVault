import type { NextRequest } from 'next/server';
import {
  handleDeletePasswordEntry,
  handleUpdatePasswordEntry,
} from '@/lib/password-handlers';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

export async function PATCH(
  req: NextRequest,
  context: { params: Promise<{ id: string }> }
) {
  const { id } = await context.params;
  return handleUpdatePasswordEntry(req, id);
}

export async function DELETE(
  req: NextRequest,
  context: { params: Promise<{ id: string }> }
) {
  const { id } = await context.params;
  return handleDeletePasswordEntry(req, id);
}
