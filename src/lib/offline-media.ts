'use client';

import type { User } from 'firebase/auth';
import {
  abortPendingUpload,
  getMediaAccessUrl,
} from './api-client';
import { sanitizeFileName } from './magic-bytes';
import type { PublicMediaItem } from './media-handlers';
import type { QuotaSummary } from './media-repo';
import {
  getActiveOfflineSignal,
  getWipeEpoch,
  idbGet,
  idbGetAllByUser,
  idbRequest,
  requestPersistentStorage,
  STORE_MEDIA_ITEMS,
  STORE_MEDIA_SAVED,
  STORE_MEDIA_THUMBS,
  STORE_QUOTA,
  STORE_UPLOAD_QUEUE,
  withGuardedWrite,
  type CachedMediaItemRecord,
  type CachedQuotaRecord,
  type CachedThumbnailRecord,
  type OfflineQueuedUploadRecord,
  type SavedMediaFileRecord,
} from './offline-db';
import { publishOfflineBroadcast } from './offline-session';
import {
  checkOfflineStorageBudget,
  createSafeOfflineDownloadBlob,
} from './offline-upload-validator';

const MAX_THUMBNAIL_CACHE_BYTES = 50 * 1024 * 1024; // 50 MB LRU cap
const MAX_THUMBNAIL_CACHE_COUNT = 1_000;
const MAX_SINGLE_THUMBNAIL_BYTES = 512 * 1024; // 512 KB hard cap per thumbnail

const inFlightThumbFetches = new Set<string>();

function stripThumbnailUrl(item: PublicMediaItem): Omit<PublicMediaItem, 'thumbnailUrl'> {
  const { thumbnailUrl: _omitted, ...rest } = item;
  void _omitted;
  return rest;
}

export function mediaItemStoreKey(userId: string, mediaId: string): string {
  return `${userId}:${mediaId}`;
}

export async function cacheQuotaSummary(userId: string, quota: QuotaSummary): Promise<void> {
  const epoch = getWipeEpoch();
  const record: CachedQuotaRecord = {
    userId,
    quota,
    updatedAt: Date.now(),
  };
  await withGuardedWrite([STORE_QUOTA], epoch, async (tx) => {
    tx.objectStore(STORE_QUOTA).put(record);
  });
}

export async function readCachedQuotaSummary(userId: string): Promise<QuotaSummary | null> {
  const rec = await idbGet<CachedQuotaRecord>(STORE_QUOTA, userId);
  return rec?.quota ?? null;
}

/**
 * Stores canonical media metadata records (ephemeral signed thumbnail URLs stripped)
 * so offline category/status/sort switches never hit cache-key dead ends.
 */
export async function cacheMediaItems(
  userId: string,
  items: PublicMediaItem[],
  replaceView?: { status: PublicMediaItem['status']; category?: PublicMediaItem['category']; isFirstPage: boolean }
): Promise<void> {
  if (items.length === 0 && !replaceView?.isFirstPage) return;
  const epoch = getWipeEpoch();
  const now = Date.now();
  const incomingIds = new Set(items.map((it) => it.id));

  await withGuardedWrite([STORE_MEDIA_ITEMS], epoch, async (tx) => {
    const store = tx.objectStore(STORE_MEDIA_ITEMS);

    // If first page of an unfiltered status view is empty, prune stale cached items for that status
    if (replaceView?.isFirstPage && !replaceView.category && items.length === 0) {
      const existing = (await idbRequest(
        store
          .index('by_user_status')
          .getAll(IDBKeyRange.only([userId, replaceView.status]))
      )) as CachedMediaItemRecord[];
      for (const row of existing) {
        if (!incomingIds.has(row.id)) {
          store.delete(row.key);
        }
      }
    }

    for (const item of items) {
      const createdAtMs = Date.parse(item.createdAt) || now;
      const rec: CachedMediaItemRecord = {
        key: mediaItemStoreKey(userId, item.id),
        userId,
        id: item.id,
        status: item.status,
        category: item.category,
        createdAtMs,
        fileSize: item.fileSize,
        item: stripThumbnailUrl(item),
        cachedAt: now,
      };
      store.put(rec);
    }
  });
}

export async function readOfflineMediaView(
  userId: string,
  params: {
    status: 'active' | 'archived' | 'deleted';
    category?: 'image' | 'video' | 'file';
    sort: 'newest' | 'largest';
  }
): Promise<PublicMediaItem[]> {
  const all = await idbGetAllByUser<CachedMediaItemRecord>(STORE_MEDIA_ITEMS, userId);
  const filtered = all.filter(
    (rec) =>
      rec.status === params.status &&
      (!params.category || rec.category === params.category)
  );

  filtered.sort((a, b) => {
    if (params.sort === 'largest') {
      return b.fileSize - a.fileSize || b.id.localeCompare(a.id);
    }
    return b.createdAtMs - a.createdAtMs || b.id.localeCompare(a.id);
  });

  return filtered.map((rec) => ({ ...rec.item, thumbnailUrl: null }));
}

export async function getCachedThumbnailBlob(
  userId: string,
  mediaId: string
): Promise<Blob | null> {
  const key = mediaItemStoreKey(userId, mediaId);
  const rec = await idbGet<CachedThumbnailRecord>(STORE_MEDIA_THUMBS, key);
  return rec?.blob ?? null;
}

export async function getAllCachedThumbnailsMap(userId: string): Promise<Map<string, Blob>> {
  const rows = await idbGetAllByUser<CachedThumbnailRecord>(STORE_MEDIA_THUMBS, userId);
  const map = new Map<string, Blob>();
  for (const row of rows) {
    map.set(row.mediaId, row.blob);
  }
  return map;
}

async function evictThumbnailLruIfNeeded(userId: string, epoch: number): Promise<void> {
  const rows = await idbGetAllByUser<CachedThumbnailRecord>(STORE_MEDIA_THUMBS, userId);
  let totalBytes = rows.reduce((sum, r) => sum + (r.byteSize || 0), 0);
  if (totalBytes <= MAX_THUMBNAIL_CACHE_BYTES && rows.length <= MAX_THUMBNAIL_CACHE_COUNT) {
    return;
  }

  // Oldest accessed first
  rows.sort((a, b) => a.lastAccessedAt - b.lastAccessedAt);
  const keysToDelete: string[] = [];
  let remainingCount = rows.length;

  for (const row of rows) {
    if (totalBytes <= MAX_THUMBNAIL_CACHE_BYTES && remainingCount <= MAX_THUMBNAIL_CACHE_COUNT) {
      break;
    }
    keysToDelete.push(row.key);
    totalBytes -= row.byteSize || 0;
    remainingCount -= 1;
  }

  if (keysToDelete.length === 0) return;
  await withGuardedWrite([STORE_MEDIA_THUMBS], epoch, async (tx) => {
    const store = tx.objectStore(STORE_MEDIA_THUMBS);
    for (const k of keysToDelete) {
      store.delete(k);
    }
  });
}

/**
 * Background WebP thumbnail caching:
 * - Strictly requires `item.hasThumbnail === true` (never auto-downloads full-res original fallbacks).
 * - Uses `cache: 'no-store'` + `mode: 'cors'` + `referrerPolicy: 'no-referrer'` so it avoids
 *   non-CORS `<img>` cache collisions and never leaves signed R2 data in browser HTTP disk cache.
 */
export async function cacheThumbnailsForItems(
  userId: string,
  items: PublicMediaItem[]
): Promise<void> {
  if (typeof window === 'undefined' || !navigator.onLine) return;
  const epoch = getWipeEpoch();
  const signal = getActiveOfflineSignal();

  const candidates = items.filter((it) => it.hasThumbnail === true && Boolean(it.thumbnailUrl));
  if (candidates.length === 0) return;

  const existingRows = await idbGetAllByUser<CachedThumbnailRecord>(STORE_MEDIA_THUMBS, userId);
  const existingIds = new Set(existingRows.map((r) => r.mediaId));
  const missing = candidates.filter((it) => !existingIds.has(it.id));
  if (missing.length === 0) return;

  let cursor = 0;
  let storedAny = false;
  const worker = async () => {
    while (cursor < missing.length) {
      if (signal.aborted || getWipeEpoch() !== epoch || !navigator.onLine) return;
      const item = missing[cursor]!;
      cursor += 1;

      const key = mediaItemStoreKey(userId, item.id);
      if (inFlightThumbFetches.has(key) || !item.thumbnailUrl) continue;
      inFlightThumbFetches.add(key);

      try {
        const res = await fetch(item.thumbnailUrl, {
          method: 'GET',
          mode: 'cors',
          credentials: 'omit',
          cache: 'no-store',
          referrerPolicy: 'no-referrer',
          signal,
        });
        if (!res.ok) continue;

        const declaredLen = Number(res.headers.get('Content-Length') ?? '0');
        if (Number.isFinite(declaredLen) && declaredLen > MAX_SINGLE_THUMBNAIL_BYTES) {
          continue;
        }

        const blob = await res.blob();
        if (blob.size <= 0 || blob.size > MAX_SINGLE_THUMBNAIL_BYTES) continue;
        if (signal.aborted || getWipeEpoch() !== epoch) return;

        const record: CachedThumbnailRecord = {
          key,
          userId,
          mediaId: item.id,
          blob,
          byteSize: blob.size,
          lastAccessedAt: Date.now(),
        };
        await withGuardedWrite([STORE_MEDIA_THUMBS], epoch, async (tx) => {
          tx.objectStore(STORE_MEDIA_THUMBS).put(record);
        });
        storedAny = true;
      } catch {
        // Non-fatal: CORS not configured on preview domain or offline transition
      } finally {
        inFlightThumbFetches.delete(key);
      }
    }
  };

  await Promise.all(Array.from({ length: Math.min(3, missing.length) }, () => worker()));
  if (storedAny && getWipeEpoch() === epoch) {
    await evictThumbnailLruIfNeeded(userId, epoch);
  }
}

export async function cacheThumbnailBlobDirectly(
  userId: string,
  mediaId: string,
  thumbBlob: Blob
): Promise<void> {
  if (thumbBlob.size <= 0 || thumbBlob.size > MAX_SINGLE_THUMBNAIL_BYTES) return;
  const epoch = getWipeEpoch();
  const record: CachedThumbnailRecord = {
    key: mediaItemStoreKey(userId, mediaId),
    userId,
    mediaId,
    blob: thumbBlob,
    byteSize: thumbBlob.size,
    lastAccessedAt: Date.now(),
  };
  await withGuardedWrite([STORE_MEDIA_THUMBS], epoch, async (tx) => {
    tx.objectStore(STORE_MEDIA_THUMBS).put(record);
  });
  await evictThumbnailLruIfNeeded(userId, epoch);
}

/**
 * Explicitly pins a verified cloud media file into IndexedDB (`media_saved_files`)
 * so the user can view/play/download it with zero internet.
 */
export async function saveMediaFileOffline(
  user: User,
  item: PublicMediaItem
): Promise<SavedMediaFileRecord> {
  const budget = await checkOfflineStorageBudget(item.fileSize);
  if (!budget.ok) {
    throw new Error(budget.reason);
  }

  const epoch = getWipeEpoch();
  const signal = getActiveOfflineSignal();

  await requestPersistentStorage();

  const access = await getMediaAccessUrl(user, item.id, item.category === 'file');
  const res = await fetch(access.url, {
    method: 'GET',
    mode: 'cors',
    credentials: 'omit',
    cache: 'no-store',
    referrerPolicy: 'no-referrer',
    signal,
  });

  if (!res.ok) {
    throw new Error(`Could not download file for offline storage (HTTP ${res.status})`);
  }

  const blob = await res.blob();
  if (blob.size <= 0) {
    throw new Error('Downloaded file was empty');
  }

  const postBudget = await checkOfflineStorageBudget(blob.size);
  if (!postBudget.ok) {
    throw new Error(postBudget.reason);
  }

  const record: SavedMediaFileRecord = {
    key: mediaItemStoreKey(user.uid, item.id),
    userId: user.uid,
    mediaId: item.id,
    item: stripThumbnailUrl(item),
    blob,
    byteSize: blob.size,
    savedAt: Date.now(),
  };

  const written = await withGuardedWrite([STORE_MEDIA_SAVED, STORE_MEDIA_ITEMS], epoch, async (tx) => {
    tx.objectStore(STORE_MEDIA_SAVED).put(record);
    const metaRec: CachedMediaItemRecord = {
      key: record.key,
      userId: user.uid,
      id: item.id,
      status: item.status,
      category: item.category,
      createdAtMs: Date.parse(item.createdAt) || Date.now(),
      fileSize: item.fileSize,
      item: stripThumbnailUrl(item),
      cachedAt: Date.now(),
    };
    tx.objectStore(STORE_MEDIA_ITEMS).put(metaRec);
    return record;
  });

  if (!written) {
    throw new Error('Offline save cancelled because the session changed.');
  }

  if (item.hasThumbnail && item.thumbnailUrl) {
    void cacheThumbnailsForItems(user.uid, [item]);
  }
  publishOfflineBroadcast({ type: 'MEDIA_OFFLINE_UPDATED', userId: user.uid });
  return written;
}

export async function removeSavedMediaFile(userId: string, mediaId: string): Promise<void> {
  const epoch = getWipeEpoch();
  const key = mediaItemStoreKey(userId, mediaId);
  await withGuardedWrite([STORE_MEDIA_SAVED], epoch, async (tx) => {
    tx.objectStore(STORE_MEDIA_SAVED).delete(key);
  });
  publishOfflineBroadcast({ type: 'MEDIA_OFFLINE_UPDATED', userId });
}

export async function getSavedMediaFile(
  userId: string,
  mediaId: string
): Promise<SavedMediaFileRecord | null> {
  return idbGet<SavedMediaFileRecord>(STORE_MEDIA_SAVED, mediaItemStoreKey(userId, mediaId));
}

export async function listSavedMediaIds(userId: string): Promise<Set<string>> {
  const rows = await idbGetAllByUser<SavedMediaFileRecord>(STORE_MEDIA_SAVED, userId);
  return new Set(rows.map((r) => r.mediaId));
}

export async function pruneDeletedMediaOffline(
  userId: string,
  deletedIds: string[]
): Promise<void> {
  if (deletedIds.length === 0) return;
  const epoch = getWipeEpoch();
  await withGuardedWrite(
    [STORE_MEDIA_ITEMS, STORE_MEDIA_THUMBS, STORE_MEDIA_SAVED],
    epoch,
    async (tx) => {
      for (const id of deletedIds) {
        const key = mediaItemStoreKey(userId, id);
        tx.objectStore(STORE_MEDIA_ITEMS).delete(key);
        tx.objectStore(STORE_MEDIA_THUMBS).delete(key);
        tx.objectStore(STORE_MEDIA_SAVED).delete(key);
      }
    }
  );
  publishOfflineBroadcast({ type: 'MEDIA_OFFLINE_UPDATED', userId });
}

function generateClientUuid(): string {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return crypto.randomUUID();
  }
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  bytes[6] = (bytes[6]! & 0x0f) | 0x40;
  bytes[8] = (bytes[8]! & 0x3f) | 0x80;
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

/**
 * Queues a pre-validated, prepared file in IndexedDB for automatic upload when online.
 * Stores a sliced Blob copy so iOS Safari cannot revoke the file-picker bookmark on backgrounding.
 */
export async function queueOfflineMediaUpload(params: {
  userId: string;
  originalName: string;
  mimeType: string;
  category: PublicMediaItem['category'];
  file: Blob;
  width?: number;
  height?: number;
  durationMs?: number;
  thumbBlob?: Blob;
  serverMediaId?: string;
}): Promise<OfflineQueuedUploadRecord> {
  const totalBytes = params.file.size + (params.thumbBlob?.size ?? 0);
  const budget = await checkOfflineStorageBudget(totalBytes);
  if (!budget.ok) {
    throw new Error(budget.reason);
  }

  await requestPersistentStorage();

  const epoch = getWipeEpoch();
  const id = params.serverMediaId ?? generateClientUuid();

  // Materialize a clean Blob copy (detached from iOS picker security-scoped handles)
  const storedBlob = new Blob([await params.file.arrayBuffer()], { type: params.mimeType });
  const storedThumb = params.thumbBlob
    ? new Blob([await params.thumbBlob.arrayBuffer()], { type: 'image/webp' })
    : null;

  const record: OfflineQueuedUploadRecord = {
    localId: id,
    serverMediaId: id,
    userId: params.userId,
    originalName: sanitizeFileName(params.originalName),
    mimeType: params.mimeType,
    category: params.category,
    fileSize: storedBlob.size,
    width: params.width ?? null,
    height: params.height ?? null,
    durationMs: params.durationMs ?? null,
    fileBlob: storedBlob,
    thumbBlob: storedThumb,
    createdAt: new Date().toISOString(),
    syncStatus: 'pending',
    retryCount: 0,
    lastError: null,
    recoverableError: true,
  };

  const written = await withGuardedWrite([STORE_UPLOAD_QUEUE], epoch, async (tx) => {
    tx.objectStore(STORE_UPLOAD_QUEUE).put(record);
    return record;
  });
  if (!written) {
    throw new Error('Could not save offline upload because your session ended.');
  }

  // Register optional Chromium Background Sync tag when supported
  if (typeof navigator !== 'undefined' && 'serviceWorker' in navigator) {
    void navigator.serviceWorker.ready
      .then((reg) => {
        const syncMgr = (reg as ServiceWorkerRegistration & {
          sync?: { register: (tag: string) => Promise<void> };
        }).sync;
        return syncMgr?.register('mediavault-sync');
      })
      .catch(() => undefined);
  }

  publishOfflineBroadcast({ type: 'MEDIA_OFFLINE_UPDATED', userId: params.userId });
  return written;
}

export async function listQueuedMediaUploads(
  userId: string
): Promise<OfflineQueuedUploadRecord[]> {
  const rows = await idbGetAllByUser<OfflineQueuedUploadRecord>(STORE_UPLOAD_QUEUE, userId);
  rows.sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt));
  return rows;
}

export async function updateQueuedMediaUpload(
  localId: string,
  patch: Partial<
    Pick<
      OfflineQueuedUploadRecord,
      'syncStatus' | 'retryCount' | 'lastError' | 'recoverableError'
    >
  >
): Promise<void> {
  const epoch = getWipeEpoch();
  await withGuardedWrite([STORE_UPLOAD_QUEUE], epoch, async (tx) => {
    const store = tx.objectStore(STORE_UPLOAD_QUEUE);
    const existing = (await idbRequest(store.get(localId))) as
      | OfflineQueuedUploadRecord
      | undefined;
    if (!existing) return;
    store.put({ ...existing, ...patch });
  });
}

export async function removeQueuedMediaUpload(
  user: User,
  localId: string,
  abortServerReservation = true
): Promise<void> {
  const existing = await idbGet<OfflineQueuedUploadRecord>(STORE_UPLOAD_QUEUE, localId);
  const epoch = getWipeEpoch();
  await withGuardedWrite([STORE_UPLOAD_QUEUE], epoch, async (tx) => {
    tx.objectStore(STORE_UPLOAD_QUEUE).delete(localId);
  });

  if (
    abortServerReservation &&
    existing &&
    typeof navigator !== 'undefined' &&
    navigator.onLine
  ) {
    await abortPendingUpload(user, existing.serverMediaId).catch(() => undefined);
  }

  publishOfflineBroadcast({ type: 'MEDIA_OFFLINE_UPDATED', userId: user.uid });
}

/**
 * Triggers a safe local browser download for an offline Blob, forcing `application/octet-stream`
 * for non-media files (PDF/ZIP/Office/TXT) so iOS Safari never renders them inline on our origin.
 */
export function triggerSafeOfflineDownload(
  blob: Blob,
  fileName: string,
  verifiedMime: string
): void {
  const safeBlob = createSafeOfflineDownloadBlob(blob, verifiedMime);
  const url = URL.createObjectURL(safeBlob);
  const a = document.createElement('a');
  a.href = url;
  a.download = sanitizeFileName(fileName);
  a.rel = 'noopener noreferrer';
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  window.setTimeout(() => {
    URL.revokeObjectURL(url);
  }, 5_000);
}
