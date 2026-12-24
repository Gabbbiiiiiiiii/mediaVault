import type { NextRequest } from 'next/server';
import {
  handleCreatePasswordEntry,
  handleListPasswords,
} from '@/lib/password-handlers';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

export async function GET(req: NextRequest) {
  return handleListPasswords(req);
}

export async function POST(req: NextRequest) {
  return handleCreatePasswordEntry(req);
}
