'use client';

import type { User } from 'firebase/auth';
import type { AdminOverviewResponse } from './admin-handlers';
import type { PublicMediaItem } from './media-handlers';
import type { QuotaSummary } from './media-repo';
import type {
  PublicEncryptedPasswordEntry,
  PublicVaultConfig,
} from './password-handlers';
import type { MediaAction } from './validation';

export class ApiClientError extends Error {
  readonly status: number;
  readonly code: string;

  constructor(message: string, status: number, code: string) {
    super(message);
    this.name = 'ApiClientError';
    this.status = status;
    this.code = code;
  }
}

async function authHeaders(
  user: User,
  json = false,
  forceRefresh = false
): Promise<HeadersInit> {
  const token = await user.getIdToken(forceRefresh);
  return {
    Authorization: `Bearer ${token}`,
    ...(json ? { 'Content-Type': 'application/json' } : {}),
  };
}

async function parseApiResponse<T>(res: Response): Promise<T> {
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const errObj = (data as { error?: { code?: string; message?: string } })?.error;
    const msg = errObj?.message ?? `Request failed (${res.status})`;
    const code = errObj?.code ?? `HTTP_${res.status}`;
    throw new ApiClientError(msg, res.status, code);
  }
  return data as T;
}

export async function requestUploadUrl(
  user: User,
  payload: {
    fileName: string;
    mimeType: string;
    fileSize: number;
    width?: number;
    height?: number;
    durationMs?: number;
    thumbSize?: number;
  }
): Promise<{
  mediaId: string;
  uploadUrl: string;
  thumbUploadUrl: string | null;
  expiresInSeconds: number;
}> {
  const res = await fetch('/api/media/upload-url', {
    method: 'POST',
    headers: await authHeaders(user, true),
    body: JSON.stringify(payload),
  });
  return parseApiResponse(res);
}

export async function completeUpload(
  user: User,
  payload: { mediaId: string; uploadedThumb?: boolean }
): Promise<{ item: PublicMediaItem }> {
  const res = await fetch('/api/media/complete', {
    method: 'POST',
    headers: await authHeaders(user, true),
    body: JSON.stringify(payload),
  });
  return parseApiResponse(res);
}

export async function listMedia(
  user: User,
  params: {
    status: 'active' | 'archived' | 'deleted';
    category?: 'image' | 'video' | 'file';
    sort: 'newest' | 'largest';
    cursor?: string | null;
    limit?: number;
  }
): Promise<{ items: PublicMediaItem[]; nextCursor: string | null }> {
  const qs = new URLSearchParams();
  qs.set('status', params.status);
  qs.set('sort', params.sort);
  if (params.category) qs.set('category', params.category);
  if (params.cursor) qs.set('cursor', params.cursor);
  if (params.limit) qs.set('limit', String(params.limit));

  const res = await fetch(`/api/media?${qs.toString()}`, {
    method: 'GET',
    headers: await authHeaders(user),
  });
  return parseApiResponse(res);
}

export async function getMediaAccessUrl(
  user: User,
  mediaId: string,
  download = false
): Promise<{
  url: string;
  expiresInSeconds: number;
  disposition: 'inline' | 'attachment';
  mimeType: string;
}> {
  const suffix = download ? '?download=1' : '';
  const res = await fetch(`/api/media/${encodeURIComponent(mediaId)}/url${suffix}`, {
    method: 'GET',
    headers: await authHeaders(user),
  });
  return parseApiResponse(res);
}

export async function mutateMediaItem(
  user: User,
  mediaId: string,
  action: MediaAction
): Promise<{ action: MediaAction; updatedCount: number; item: PublicMediaItem | null }> {
  const res = await fetch(`/api/media/${encodeURIComponent(mediaId)}`, {
    method: 'PATCH',
    headers: await authHeaders(user, true),
    body: JSON.stringify({ action }),
  });
  return parseApiResponse(res);
}

export async function mutateMediaBatch(
  user: User,
  ids: string[],
  action: MediaAction
): Promise<{ action: MediaAction; updatedCount: number; items: PublicMediaItem[] }> {
  const res = await fetch('/api/media/batch', {
    method: 'PATCH',
    headers: await authHeaders(user, true),
    body: JSON.stringify({ ids, action }),
  });
  return parseApiResponse(res);
}

export async function fetchQuotaSummary(user: User): Promise<QuotaSummary> {
  const res = await fetch('/api/media/quota', {
    method: 'GET',
    headers: await authHeaders(user),
  });
  return parseApiResponse(res);
}

export async function fetchCurrentUserRole(
  user: User
): Promise<{ uid: string; email: string | null; isAdmin: boolean }> {
  const res = await fetch('/api/auth/me', {
    method: 'GET',
    headers: await authHeaders(user),
  });
  return parseApiResponse(res);
}

export async function verifyUserSession(
  user: User,
  forceRefresh = false
): Promise<
  | { ok: true; uid: string; email: string | null }
  | { ok: false; status: number; code: string; message: string }
> {
  const token = await user.getIdToken(forceRefresh);
  const res = await fetch('/api/user/verify', {
    method: 'GET',
    headers: {
      Authorization: `Bearer ${token}`,
    },
  });
  const data = (await res.json().catch(() => ({}))) as {
    verified?: boolean;
    uid?: string;
    email?: string | null;
    error?: { code?: string; message?: string };
  };
  if (res.ok && data.verified === true && typeof data.uid === 'string') {
    return { ok: true, uid: data.uid, email: data.email ?? null };
  }
  return {
    ok: false,
    status: res.status,
    code: data.error?.code ?? `HTTP_${res.status}`,
    message:
      data.error?.message ??
      'Administrator accounts cannot access the User Vault.',
  };
}

export async function verifyAdminSession(
  user: User,
  forceRefresh = false
): Promise<{ ok: true; uid: string; email: string | null } | { ok: false; status: number; message: string }> {
  const token = await user.getIdToken(forceRefresh);
  const res = await fetch('/api/admin/verify', {
    method: 'GET',
    headers: {
      Authorization: `Bearer ${token}`,
    },
  });
  const data = (await res.json().catch(() => ({}))) as {
    verified?: boolean;
    uid?: string;
    email?: string | null;
    error?: { message?: string };
  };
  if (res.ok && data.verified === true && typeof data.uid === 'string') {
    return { ok: true, uid: data.uid, email: data.email ?? null };
  }
  return {
    ok: false,
    status: res.status,
    message: data.error?.message ?? 'Administrator privileges required',
  };
}

export async function fetchAdminOverview(user: User): Promise<AdminOverviewResponse> {
  const res = await fetch('/api/admin/overview', {
    method: 'GET',
    headers: await authHeaders(user),
  });
  return parseApiResponse(res);
}

export async function updateAdminUserQuota(
  user: User,
  uid: string,
  quotaBytes: number
): Promise<{ uid: string; usedBytes: number; quotaBytes: number }> {
  const res = await fetch(`/api/admin/users/${encodeURIComponent(uid)}/quota`, {
    method: 'PATCH',
    headers: await authHeaders(user, true),
    body: JSON.stringify({ quotaBytes }),
  });
  return parseApiResponse(res);
}

export async function updateAdminUserStatus(
  user: User,
  uid: string,
  disabled: boolean
): Promise<{ uid: string; disabled: boolean }> {
  const res = await fetch(`/api/admin/users/${encodeURIComponent(uid)}/status`, {
    method: 'PATCH',
    headers: await authHeaders(user, true),
    body: JSON.stringify({ disabled }),
  });
  return parseApiResponse(res);
}

export async function fetchPasswordVault(
  user: User,
  params?: { limit?: number; cursor?: string | null }
): Promise<{
  configured: boolean;
  config: PublicVaultConfig | null;
  totalCount: number;
  entries: PublicEncryptedPasswordEntry[];
  nextCursor: string | null;
}> {
  const qs = new URLSearchParams();
  if (typeof params?.limit === 'number') qs.set('limit', String(params.limit));
  if (params?.cursor) qs.set('cursor', params.cursor);
  const query = qs.toString();
  const res = await fetch(`/api/passwords${query ? `?${query}` : ''}`, {
    method: 'GET',
    headers: await authHeaders(user),
  });
  return parseApiResponse(res);
}

export async function setupPasswordVault(
  user: User,
  config: PublicVaultConfig
): Promise<{ configured: boolean; config: PublicVaultConfig }> {
  const res = await fetch('/api/passwords/setup', {
    method: 'POST',
    headers: await authHeaders(user, true),
    body: JSON.stringify(config),
  });
  return parseApiResponse(res);
}

export async function resetPasswordVault(
  user: User,
  forceRefreshToken = false
): Promise<{ reset: boolean }> {
  const res = await fetch('/api/passwords/reset', {
    method: 'POST',
    headers: await authHeaders(user, true, forceRefreshToken),
    body: JSON.stringify({ confirmReset: true }),
  });
  return parseApiResponse(res);
}

export async function createEncryptedPasswordEntry(
  user: User,
  blob: { id: string; vaultId: string; iv: string; ciphertext: string; version: number }
): Promise<{ entry: PublicEncryptedPasswordEntry }> {
  const res = await fetch('/api/passwords', {
    method: 'POST',
    headers: await authHeaders(user, true),
    body: JSON.stringify(blob),
  });
  return parseApiResponse(res);
}

export async function updateEncryptedPasswordEntry(
  user: User,
  id: string,
  blob: { vaultId: string; iv: string; ciphertext: string; version: number }
): Promise<{ entry: PublicEncryptedPasswordEntry }> {
  const res = await fetch(`/api/passwords/${encodeURIComponent(id)}`, {
    method: 'PATCH',
    headers: await authHeaders(user, true),
    body: JSON.stringify(blob),
  });
  return parseApiResponse(res);
}

export async function deleteEncryptedPasswordEntry(
  user: User,
  id: string
): Promise<{ deleted: boolean; id: string }> {
  const res = await fetch(`/api/passwords/${encodeURIComponent(id)}`, {
    method: 'DELETE',
    headers: await authHeaders(user),
  });
  return parseApiResponse(res);
}

export function uploadDirectToR2(
  presignedUrl: string,
  file: Blob,
  contentType: string,
  onProgress?: (pct: number) => void
): Promise<void> {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open('PUT', presignedUrl, true);
    xhr.setRequestHeader('Content-Type', contentType);
    xhr.upload.onprogress = (ev) => {
      if (ev.lengthComputable && onProgress) {
        onProgress(Math.round((ev.loaded / ev.total) * 100));
      }
    };
    xhr.onload = () => {
      if (xhr.status >= 200 && xhr.status < 300) {
        onProgress?.(100);
        resolve();
      } else {
        reject(new Error(`Direct R2 upload failed (HTTP ${xhr.status})`));
      }
    };
    xhr.onerror = () => reject(new Error('Network error during direct R2 upload'));
    xhr.send(file);
  });
}
