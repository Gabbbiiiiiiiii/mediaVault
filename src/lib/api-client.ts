'use client';

import type { User } from 'firebase/auth';
import type { AdminOverviewResponse } from './admin-handlers';
import type { PublicMediaItem } from './media-handlers';
import type { QuotaSummary } from './media-repo';
import type {
  PublicEncryptedPasswordEntry,
  PublicRecoveryMeta,
  PublicVaultConfig,
} from './password-handlers';
import type { MediaAction } from './validation';

export class ApiClientError extends Error {
  readonly status: number;
  readonly code: string;
  readonly retryAfterSeconds?: number;
  readonly serverEntry?: PublicEncryptedPasswordEntry;

  constructor(
    message: string,
    status: number,
    code: string,
    extra?: { retryAfterSeconds?: number; serverEntry?: PublicEncryptedPasswordEntry }
  ) {
    super(message);
    this.name = 'ApiClientError';
    this.status = status;
    this.code = code;
    this.retryAfterSeconds = extra?.retryAfterSeconds;
    this.serverEntry = extra?.serverEntry;
  }
}

export class R2UploadError extends Error {
  readonly status: number;
  readonly isNetwork: boolean;

  constructor(message: string, status: number, isNetwork = false) {
    super(message);
    this.name = 'R2UploadError';
    this.status = status;
    this.isNetwork = isNetwork;
  }
}

const DEFAULT_API_TIMEOUT_MS = 25_000;
const R2_PUT_TIMEOUT_MS = 180_000;

export function isLikelyNetworkError(err: unknown): boolean {
  if (err instanceof R2UploadError) {
    return err.isNetwork;
  }
  if (err instanceof ApiClientError) {
    return false;
  }
  if (typeof err === 'object' && err !== null && 'code' in err) {
    const code = String((err as { code?: unknown }).code);
    if (code === 'auth/network-request-failed') return true;
    if (code.startsWith('auth/')) return false;
  }
  if (err instanceof TypeError) return true;
  if (err instanceof DOMException && (err.name === 'AbortError' || err.name === 'TimeoutError')) {
    return true;
  }
  if (err instanceof Error && (err.name === 'AbortError' || err.name === 'TimeoutError')) {
    return true;
  }
  return false;
}

async function fetchWithTimeout(
  input: string,
  init: RequestInit & { timeoutMs?: number } = {}
): Promise<Response> {
  const { timeoutMs = DEFAULT_API_TIMEOUT_MS, signal: externalSignal, ...rest } = init;
  const controller = new AbortController();
  const onExternalAbort = () => controller.abort();
  if (externalSignal) {
    if (externalSignal.aborted) {
      controller.abort();
    } else {
      externalSignal.addEventListener('abort', onExternalAbort, { once: true });
    }
  }
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(input, { ...rest, signal: controller.signal });
  } finally {
    clearTimeout(timer);
    if (externalSignal) {
      externalSignal.removeEventListener('abort', onExternalAbort);
    }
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
    const retryAfterRaw = res.headers.get('Retry-After');
    const retryAfterNum = retryAfterRaw ? Number(retryAfterRaw) : NaN;
    const serverEntry = (data as { serverEntry?: PublicEncryptedPasswordEntry })?.serverEntry;
    throw new ApiClientError(msg, res.status, code, {
      retryAfterSeconds:
        Number.isFinite(retryAfterNum) && retryAfterNum > 0 ? retryAfterNum : undefined,
      serverEntry,
    });
  }
  return data as T;
}

export type UploadUrlResponse =
  | {
      alreadyCompleted: true;
      mediaId: string;
      item: PublicMediaItem;
    }
  | {
      alreadyCompleted?: false;
      mediaId: string;
      uploadUrl: string;
      thumbUploadUrl: string | null;
      expiresInSeconds: number;
    };

export async function requestUploadUrl(
  user: User,
  payload: {
    mediaId?: string;
    fileName: string;
    mimeType: string;
    fileSize: number;
    width?: number;
    height?: number;
    durationMs?: number;
    thumbSize?: number;
  }
): Promise<UploadUrlResponse> {
  const res = await fetchWithTimeout('/api/media/upload-url', {
    method: 'POST',
    headers: await authHeaders(user, true),
    body: JSON.stringify(payload),
  });
  return parseApiResponse(res);
}

export async function abortPendingUpload(
  user: User,
  mediaId: string
): Promise<{ aborted: boolean; mediaId: string }> {
  const res = await fetchWithTimeout(`/api/media/pending/${encodeURIComponent(mediaId)}`, {
    method: 'DELETE',
    headers: await authHeaders(user),
  });
  return parseApiResponse(res);
}

export async function completeUpload(
  user: User,
  payload: { mediaId: string; uploadedThumb?: boolean }
): Promise<{ item: PublicMediaItem }> {
  const res = await fetchWithTimeout('/api/media/complete', {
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

  const res = await fetchWithTimeout(`/api/media?${qs.toString()}`, {
    method: 'GET',
    headers: await authHeaders(user),
  });
  return parseApiResponse(res);
}

export interface MediaAccessUrlResult {
  url: string;
  expiresInSeconds: number;
  disposition: 'inline' | 'attachment';
  mimeType: string;
}

const SIGNED_URL_CACHE_MAX = 200;
const SIGNED_URL_SAFETY_MARGIN_MS = 120_000; // Refresh 2 min before R2 600s expiry
const mediaUrlCache = new Map<string, { data: MediaAccessUrlResult; expiresAt: number }>();
const mediaUrlInFlight = new Map<string, Promise<MediaAccessUrlResult>>();
const preloadedImageUrls = new Set<string>();

function mediaUrlCacheKey(uid: string, mediaId: string, download: boolean): string {
  return `${uid}:${mediaId}:${download ? 'dl' : 'view'}`;
}

function getCachedMediaUrl(key: string): MediaAccessUrlResult | null {
  const entry = mediaUrlCache.get(key);
  if (!entry) return null;
  if (Date.now() >= entry.expiresAt) {
    mediaUrlCache.delete(key);
    return null;
  }
  return entry.data;
}

function setCachedMediaUrl(key: string, data: MediaAccessUrlResult): void {
  if (mediaUrlCache.size >= SIGNED_URL_CACHE_MAX) {
    const oldestKey = mediaUrlCache.keys().next().value;
    if (oldestKey) mediaUrlCache.delete(oldestKey);
  }
  const ttlMs = Math.max(30_000, data.expiresInSeconds * 1000 - SIGNED_URL_SAFETY_MARGIN_MS);
  mediaUrlCache.set(key, { data, expiresAt: Date.now() + ttlMs });
}

export function invalidateMediaUrlCache(mediaId: string): void {
  const marker = `:${mediaId}:`;
  for (const key of mediaUrlCache.keys()) {
    if (key.includes(marker)) mediaUrlCache.delete(key);
  }
}

export function clearMediaUrlCache(): void {
  mediaUrlCache.clear();
  mediaUrlInFlight.clear();
  preloadedImageUrls.clear();
}

export function peekCachedMediaAccessUrl(
  user: User,
  mediaId: string,
  download = false
): MediaAccessUrlResult | null {
  return getCachedMediaUrl(mediaUrlCacheKey(user.uid, mediaId, download));
}

export async function getMediaAccessUrl(
  user: User,
  mediaId: string,
  download = false
): Promise<MediaAccessUrlResult> {
  const key = mediaUrlCacheKey(user.uid, mediaId, download);
  const cached = getCachedMediaUrl(key);
  if (cached) return cached;

  const existing = mediaUrlInFlight.get(key);
  if (existing) return existing;

  const suffix = download ? '?download=1' : '';
  const promise = (async () => {
    const res = await fetch(`/api/media/${encodeURIComponent(mediaId)}/url${suffix}`, {
      method: 'GET',
      headers: await authHeaders(user),
    });
    const data = await parseApiResponse<MediaAccessUrlResult>(res);
    setCachedMediaUrl(key, data);
    // For non-media files, preview URL already has attachment disposition — also satisfy download lookups
    if (!download && data.disposition === 'attachment') {
      setCachedMediaUrl(mediaUrlCacheKey(user.uid, mediaId, true), data);
    }
    return data;
  })();

  mediaUrlInFlight.set(key, promise);
  try {
    return await promise;
  } finally {
    mediaUrlInFlight.delete(key);
  }
}

/**
 * Silently warms the signed URL cache (and browser image cache for raster images) on hover
 * or adjacent gallery navigation so opening/flipping items feels instantaneous.
 */
export function prefetchMediaAccessUrl(
  user: User,
  item: Pick<PublicMediaItem, 'id' | 'category'>
): void {
  void getMediaAccessUrl(user, item.id, false)
    .then((res) => {
      if (
        item.category === 'image' &&
        res.disposition === 'inline' &&
        typeof window !== 'undefined' &&
        !preloadedImageUrls.has(res.url)
      ) {
        if (preloadedImageUrls.size >= 60) {
          const oldest = preloadedImageUrls.values().next().value;
          if (oldest) preloadedImageUrls.delete(oldest);
        }
        preloadedImageUrls.add(res.url);
        const img = new window.Image();
        img.referrerPolicy = 'no-referrer';
        img.decoding = 'async';
        img.src = res.url;
      }
    })
    .catch(() => {
      // Best-effort prefetch; errors surface only on explicit user view
    });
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
  | { ok: true; uid: string; email: string | null; serverTimeMs: number | null }
  | { ok: false; status: number; code: string; message: string }
> {
  const token = await user.getIdToken(forceRefresh);
  const res = await fetchWithTimeout('/api/user/verify', {
    method: 'GET',
    headers: {
      Authorization: `Bearer ${token}`,
    },
    timeoutMs: 12_000,
  });
  const dateHeader = res.headers.get('Date');
  const parsedDate = dateHeader ? Date.parse(dateHeader) : NaN;
  const serverTimeMs = Number.isFinite(parsedDate) ? parsedDate : null;

  const data = (await res.json().catch(() => ({}))) as {
    verified?: boolean;
    uid?: string;
    email?: string | null;
    error?: { code?: string; message?: string };
  };
  if (res.ok && data.verified === true && typeof data.uid === 'string') {
    return { ok: true, uid: data.uid, email: data.email ?? null, serverTimeMs };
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

export async function initPasswordVaultSetup(
  user: User,
  mode: 'setup' | 'upgrade' | 'update_recovery' = 'setup',
  forceRefreshToken = false
): Promise<{
  enrollmentId: string;
  vaultId: string;
  recoveryPepper: string;
  totpWrapKey: string;
  totpSecretBase32: string;
  otpauthUri: string;
  expiresInSeconds: number;
}> {
  const res = await fetch('/api/passwords/setup/init', {
    method: 'POST',
    headers: await authHeaders(user, true, forceRefreshToken),
    body: JSON.stringify({ mode }),
  });
  return parseApiResponse(res);
}

export async function setupPasswordVaultV2(
  user: User,
  payload: {
    enrollmentId: string;
    vaultId: string;
    kdfSalt: string;
    kdfIterations: number;
    verifierIv: string;
    verifierCiphertext: string;
    masterWrappedDek: string;
    masterWrappedDekIv: string;
    dekProof: string;
    enableQuestion: boolean;
    recoveryQuestion?: string;
    recoverySalt?: string;
    recoveryIterations?: number;
    proofHash?: string;
    recoveryWrappedDek?: string;
    recoveryWrappedDekIv?: string;
    enableTotp: boolean;
    totpCode?: string;
    totpWrappedDek?: string;
    totpWrappedDekIv?: string;
    version: 2;
  }
): Promise<{ configured: boolean; config: PublicVaultConfig }> {
  const res = await fetch('/api/passwords/setup', {
    method: 'POST',
    headers: await authHeaders(user, true),
    body: JSON.stringify(payload),
  });
  return parseApiResponse(res);
}

export async function fetchPasswordRecoveryMeta(user: User): Promise<PublicRecoveryMeta> {
  const res = await fetch('/api/passwords/recovery/meta', {
    method: 'GET',
    headers: await authHeaders(user),
  });
  return parseApiResponse(res);
}

export type PasswordRecoveryChallengeResponse =
  | {
      method: 'question';
      grantId: string;
      vaultId: string;
      recoveryPepper: string;
      recoveryWrappedDek: string;
      recoveryWrappedDekIv: string;
      expiresInSeconds: number;
    }
  | {
      method: 'totp';
      grantId: string;
      vaultId: string;
      totpWrapKey: string;
      totpWrappedDek: string;
      totpWrappedDekIv: string;
      expiresInSeconds: number;
    };

export async function submitPasswordRecoveryChallenge(
  user: User,
  payload:
    | { method: 'question'; proofHash: string }
    | { method: 'totp'; totpCode: string },
  forceRefreshToken = false
): Promise<PasswordRecoveryChallengeResponse> {
  const res = await fetch('/api/passwords/recovery/challenge', {
    method: 'POST',
    headers: await authHeaders(user, true, forceRefreshToken),
    body: JSON.stringify(payload),
  });
  return parseApiResponse(res);
}

export async function completePasswordRecovery(
  user: User,
  payload: {
    grantId: string;
    vaultId: string;
    kdfSalt: string;
    kdfIterations: number;
    verifierIv: string;
    verifierCiphertext: string;
    masterWrappedDek: string;
    masterWrappedDekIv: string;
    dekProof: string;
  },
  forceRefreshToken = false
): Promise<{ recovered: boolean; config: PublicVaultConfig }> {
  const res = await fetch('/api/passwords/recovery/complete', {
    method: 'POST',
    headers: await authHeaders(user, true, forceRefreshToken),
    body: JSON.stringify(payload),
  });
  return parseApiResponse(res);
}

export async function updatePasswordRecoverySettings(
  user: User,
  payload: {
    enrollmentId: string;
    vaultId: string;
    dekProof: string;
    enableQuestion: boolean;
    recoveryQuestion?: string;
    recoverySalt?: string;
    recoveryIterations?: number;
    proofHash?: string;
    recoveryWrappedDek?: string;
    recoveryWrappedDekIv?: string;
    enableTotp: boolean;
    totpCode?: string;
    totpWrappedDek?: string;
    totpWrappedDekIv?: string;
  },
  forceRefreshToken = false
): Promise<{ updated: boolean; config: PublicVaultConfig }> {
  const res = await fetch('/api/passwords/recovery/settings', {
    method: 'POST',
    headers: await authHeaders(user, true, forceRefreshToken),
    body: JSON.stringify(payload),
  });
  return parseApiResponse(res);
}

export async function upgradePasswordVaultV1ToV2(
  user: User,
  payload: {
    enrollmentId: string;
    vaultId: string;
    kdfSalt: string;
    kdfIterations: number;
    verifierIv: string;
    verifierCiphertext: string;
    masterWrappedDek: string;
    masterWrappedDekIv: string;
    dekProof: string;
    enableQuestion: boolean;
    recoveryQuestion?: string;
    recoverySalt?: string;
    recoveryIterations?: number;
    proofHash?: string;
    recoveryWrappedDek?: string;
    recoveryWrappedDekIv?: string;
    enableTotp: boolean;
    totpCode?: string;
    totpWrappedDek?: string;
    totpWrappedDekIv?: string;
    version: 2;
    entries: Array<{ id: string; iv: string; ciphertext: string; version: 2 }>;
  },
  forceRefreshToken = false
): Promise<{ upgraded: boolean; config: PublicVaultConfig }> {
  const res = await fetch('/api/passwords/upgrade', {
    method: 'POST',
    headers: await authHeaders(user, true, forceRefreshToken),
    body: JSON.stringify(payload),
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
  const res = await fetchWithTimeout('/api/passwords', {
    method: 'POST',
    headers: await authHeaders(user, true),
    body: JSON.stringify(blob),
  });
  return parseApiResponse(res);
}

export async function updateEncryptedPasswordEntry(
  user: User,
  id: string,
  blob: {
    vaultId: string;
    iv: string;
    ciphertext: string;
    version: number;
    expectedIv?: string;
  }
): Promise<{ entry: PublicEncryptedPasswordEntry }> {
  const res = await fetchWithTimeout(`/api/passwords/${encodeURIComponent(id)}`, {
    method: 'PATCH',
    headers: await authHeaders(user, true),
    body: JSON.stringify(blob),
  });
  return parseApiResponse(res);
}

export async function deleteEncryptedPasswordEntry(
  user: User,
  id: string,
  epoch?: { vaultId: string; version: number }
): Promise<{ deleted: boolean; id: string }> {
  const qs = new URLSearchParams();
  if (epoch) {
    qs.set('vaultId', epoch.vaultId);
    qs.set('version', String(epoch.version));
  }
  const suffix = qs.toString() ? `?${qs.toString()}` : '';
  const res = await fetchWithTimeout(`/api/passwords/${encodeURIComponent(id)}${suffix}`, {
    method: 'DELETE',
    headers: await authHeaders(user),
  });
  return parseApiResponse(res);
}

export function uploadDirectToR2(
  presignedUrl: string,
  file: Blob,
  contentType: string,
  onProgress?: (pct: number) => void,
  signal?: AbortSignal
): Promise<void> {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open('PUT', presignedUrl, true);
    xhr.timeout = R2_PUT_TIMEOUT_MS;
    xhr.setRequestHeader('Content-Type', contentType);

    const onAbort = () => {
      xhr.abort();
      reject(new R2UploadError('Upload aborted', 0, true));
    };
    if (signal) {
      if (signal.aborted) {
        reject(new R2UploadError('Upload aborted', 0, true));
        return;
      }
      signal.addEventListener('abort', onAbort, { once: true });
    }
    const cleanup = () => {
      if (signal) signal.removeEventListener('abort', onAbort);
    };

    xhr.upload.onprogress = (ev) => {
      if (ev.lengthComputable && onProgress) {
        onProgress(Math.round((ev.loaded / ev.total) * 100));
      }
    };
    xhr.onload = () => {
      cleanup();
      if (xhr.status >= 200 && xhr.status < 300) {
        onProgress?.(100);
        resolve();
      } else {
        reject(new R2UploadError(`Direct R2 upload failed (HTTP ${xhr.status})`, xhr.status, false));
      }
    };
    xhr.onerror = () => {
      cleanup();
      reject(new R2UploadError('Network error during direct R2 upload', 0, true));
    };
    xhr.ontimeout = () => {
      cleanup();
      reject(new R2UploadError('Direct R2 upload timed out', 0, true));
    };
    xhr.send(file);
  });
}
