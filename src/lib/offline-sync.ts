'use client';

import type { User } from 'firebase/auth';
import {
  ApiClientError,
  completeUpload,
  isLikelyNetworkError,
  R2UploadError,
  requestUploadUrl,
  uploadDirectToR2,
  verifyUserSession,
} from './api-client';
import type { PublicMediaItem } from './media-handlers';
import {
  getActiveOfflineSignal,
  getWipeEpoch,
  STORE_UPLOAD_QUEUE,
  withGuardedWrite,
  type OfflineQueuedUploadRecord,
} from './offline-db';
import {
  cacheMediaItems,
  cacheThumbnailBlobDirectly,
  listQueuedMediaUploads,
  updateQueuedMediaUpload,
} from './offline-media';
import {
  listPasswordOutbox,
  syncPasswordOutbox,
} from './offline-passwords';
import {
  classifyAuthFailure,
  publishOfflineBroadcast,
  recordOfflineSession,
  signOutAndWipeAll,
} from './offline-session';

export interface SyncStatusSnapshot {
  syncing: boolean;
  pendingMediaCount: number;
  failedMediaCount: number;
  pendingPasswordCount: number;
  failedPasswordCount: number;
  conflictPasswordCount: number;
  lastSyncedAt: number | null;
  lastError: string | null;
}

type SyncListener = (snapshot: SyncStatusSnapshot) => void;
type MediaSyncedListener = (item: PublicMediaItem) => void;

const syncListeners = new Set<SyncListener>();
const mediaSyncedListeners = new Set<MediaSyncedListener>();

let inProcessSyncRunning = false;
let currentSnapshot: SyncStatusSnapshot = {
  syncing: false,
  pendingMediaCount: 0,
  failedMediaCount: 0,
  pendingPasswordCount: 0,
  failedPasswordCount: 0,
  conflictPasswordCount: 0,
  lastSyncedAt: null,
  lastError: null,
};

function emitSnapshot(patch: Partial<SyncStatusSnapshot>): void {
  currentSnapshot = { ...currentSnapshot, ...patch };
  for (const listener of syncListeners) {
    try {
      listener(currentSnapshot);
    } catch {
      // Ignore subscriber errors
    }
  }
}

export function getSyncStatusSnapshot(): SyncStatusSnapshot {
  return currentSnapshot;
}

export function subscribeSyncStatus(listener: SyncListener): () => void {
  syncListeners.add(listener);
  listener(currentSnapshot);
  return () => {
    syncListeners.delete(listener);
  };
}

export function subscribeMediaSynced(listener: MediaSyncedListener): () => void {
  mediaSyncedListeners.add(listener);
  return () => {
    mediaSyncedListeners.delete(listener);
  };
}

export async function refreshPendingSyncCounts(userId: string): Promise<SyncStatusSnapshot> {
  const [uploads, pwOps] = await Promise.all([
    listQueuedMediaUploads(userId),
    listPasswordOutbox(userId),
  ]);

  const pendingMediaCount = uploads.filter((u) => u.syncStatus !== 'failed').length;
  const failedMediaCount = uploads.filter((u) => u.syncStatus === 'failed').length;
  const conflictPasswordCount = pwOps.filter((o) => o.syncStatus === 'conflict').length;
  const failedPasswordCount = pwOps.filter((o) => o.syncStatus === 'failed').length;
  const pendingPasswordCount = pwOps.filter(
    (o) => o.syncStatus === 'pending' || o.syncStatus === 'syncing'
  ).length;

  emitSnapshot({
    pendingMediaCount,
    failedMediaCount,
    pendingPasswordCount,
    failedPasswordCount,
    conflictPasswordCount,
  });
  return currentSnapshot;
}

async function runWithCrossTabLock<T>(lockName: string, fn: () => Promise<T>): Promise<T | null> {
  if (inProcessSyncRunning) return null;
  inProcessSyncRunning = true;
  try {
    if (typeof navigator !== 'undefined' && navigator.locks?.request) {
      return await navigator.locks.request(
        lockName,
        { ifAvailable: true },
        async (lock) => {
          if (!lock) return null;
          return fn();
        }
      );
    }
    return await fn();
  } finally {
    inProcessSyncRunning = false;
  }
}

async function syncSingleQueuedMediaUpload(
  user: User,
  record: OfflineQueuedUploadRecord,
  epoch: number,
  signal: AbortSignal
): Promise<{ status: 'synced' | 'retry_later' | 'failed' | 'auth_revoked'; item?: PublicMediaItem }> {
  await updateQueuedMediaUpload(record.localId, {
    syncStatus: 'syncing',
    lastError: null,
  });

  try {
    // 1. Idempotent upload reservation (reuses existing pending row or detects prior completion)
    const ticket = await requestUploadUrl(user, {
      mediaId: record.serverMediaId,
      fileName: record.originalName,
      mimeType: record.mimeType,
      fileSize: record.fileSize,
      width: record.width ?? undefined,
      height: record.height ?? undefined,
      durationMs: record.durationMs ?? undefined,
      thumbSize: record.thumbBlob?.size,
    });

    let completedItem: PublicMediaItem;

    if (ticket.alreadyCompleted) {
      completedItem = ticket.item;
    } else {
      // 2. Direct PUT to R2 (main + optional WebP thumbnail in parallel)
      let uploadedThumb = false;
      const mainPut = uploadDirectToR2(
        ticket.uploadUrl,
        record.fileBlob,
        record.mimeType,
        undefined,
        signal
      );

      const thumbPut =
        ticket.thumbUploadUrl && record.thumbBlob
          ? uploadDirectToR2(
              ticket.thumbUploadUrl,
              record.thumbBlob,
              'image/webp',
              undefined,
              signal
            )
              .then(() => {
                uploadedThumb = true;
              })
              .catch(() => {
                uploadedThumb = false;
              })
          : Promise.resolve();

      await Promise.all([mainPut, thumbPut]);

      // 3. Server-side R2 size & magic-byte verification -> active
      const { item } = await completeUpload(user, {
        mediaId: ticket.mediaId,
        uploadedThumb,
      });
      completedItem = item;
    }

    if (signal.aborted || getWipeEpoch() !== epoch) {
      return { status: 'retry_later' };
    }

    // 4. Remove from upload queue & update local media/thumbnail caches
    await withGuardedWrite([STORE_UPLOAD_QUEUE], epoch, async (tx) => {
      tx.objectStore(STORE_UPLOAD_QUEUE).delete(record.localId);
    });
    await cacheMediaItems(user.uid, [completedItem]);
    if (record.thumbBlob && completedItem.hasThumbnail) {
      await cacheThumbnailBlobDirectly(user.uid, completedItem.id, record.thumbBlob).catch(
        () => undefined
      );
    }

    for (const listener of mediaSyncedListeners) {
      try {
        listener(completedItem);
      } catch {
        // Ignore subscriber errors
      }
    }

    return { status: 'synced', item: completedItem };
  } catch (err) {
    // R2UploadError (e.g. expired presigned PUT 403 or dropped socket) must NEVER trigger auth sign-out
    if (err instanceof R2UploadError) {
      await updateQueuedMediaUpload(record.localId, {
        syncStatus: 'pending',
        retryCount: record.retryCount + 1,
        lastError: err.isNetwork ? null : err.message,
        recoverableError: true,
      });
      return { status: 'retry_later' };
    }

    const authClass = classifyAuthFailure(err);
    if (authClass === 'hard_auth_rejected') {
      await signOutAndWipeAll('Your session expired or was revoked. Offline vault data was cleared.');
      return { status: 'auth_revoked' };
    }

    if (isLikelyNetworkError(err)) {
      await updateQueuedMediaUpload(record.localId, {
        syncStatus: 'pending',
        retryCount: record.retryCount + 1,
        recoverableError: true,
      });
      return { status: 'retry_later' };
    }

    if (err instanceof ApiClientError) {
      if (err.status === 429 || err.status >= 500) {
        await updateQueuedMediaUpload(record.localId, {
          syncStatus: 'pending',
          retryCount: record.retryCount + 1,
          recoverableError: true,
        });
        return { status: 'retry_later' };
      }

      // 413 QUOTA_EXCEEDED is recoverable once the user frees space; 422 content rejections are permanent
      const recoverable = err.status === 413 && err.code === 'QUOTA_EXCEEDED';
      await updateQueuedMediaUpload(record.localId, {
        syncStatus: 'failed',
        retryCount: record.retryCount + 1,
        lastError: err.message,
        recoverableError: recoverable,
      });
      return { status: 'failed' };
    }

    await updateQueuedMediaUpload(record.localId, {
      syncStatus: 'pending',
      retryCount: record.retryCount + 1,
      lastError: err instanceof Error ? err.message : 'Upload sync paused',
      recoverableError: true,
    });
    return { status: 'retry_later' };
  }
}

/**
 * Unified reconnect & manual sync entrypoint:
 * 1. Re-verifies user session with `forceRefresh = true` (catches bans, revocations, admin promotions).
 * 2. Drains `password_outbox` FIRST (encrypted ciphertexts — works even when vault is locked).
 * 3. Drains `media_upload_queue` with concurrency = 2 through the idempotent two-phase R2 pipeline.
 */
export async function runUnifiedOfflineSync(
  user: User,
  options?: { includeFailedRecoverable?: boolean }
): Promise<{ verified: boolean; syncedMedia: number; syncedPasswords: number }> {
  if (typeof navigator !== 'undefined' && navigator.onLine === false) {
    await refreshPendingSyncCounts(user.uid);
    return { verified: false, syncedMedia: 0, syncedPasswords: 0 };
  }

  const res = await runWithCrossTabLock(`mediavault-sync-${user.uid}`, async () => {
    const epoch = getWipeEpoch();
    const signal = getActiveOfflineSignal();
    emitSnapshot({ syncing: true, lastError: null });

    try {
      // 1. Mandatory fresh server session verification before syncing any offline mutations
      let verifyRes;
      try {
        verifyRes = await verifyUserSession(user, true);
      } catch (err) {
        if (classifyAuthFailure(err) === 'hard_auth_rejected') {
          await signOutAndWipeAll(
            'Your account access was revoked or disabled. Local offline data has been wiped.'
          );
          return { verified: false, syncedMedia: 0, syncedPasswords: 0 };
        }
        // Still offline / captive portal
        return { verified: false, syncedMedia: 0, syncedPasswords: 0 };
      }

      if (!verifyRes.ok) {
        if (verifyRes.status === 401 || verifyRes.status === 403) {
          await signOutAndWipeAll(verifyRes.message);
          return { verified: false, syncedMedia: 0, syncedPasswords: 0 };
        }
        emitSnapshot({ lastError: verifyRes.message });
        return { verified: false, syncedMedia: 0, syncedPasswords: 0 };
      }

      if (signal.aborted || getWipeEpoch() !== epoch) {
        return { verified: false, syncedMedia: 0, syncedPasswords: 0 };
      }

      await recordOfflineSession({
        uid: verifyRes.uid,
        email: verifyRes.email,
        serverTimeMs: verifyRes.serverTimeMs,
      });
      publishOfflineBroadcast({ type: 'SESSION_VERIFIED', userId: user.uid, ok: true });

      // 2. Drain Password Vault outbox FIRST
      const pwResult = await syncPasswordOutbox(user, signal);
      if (pwResult.abortedForAuth || signal.aborted || getWipeEpoch() !== epoch) {
        return { verified: false, syncedMedia: 0, syncedPasswords: pwResult.syncedCount };
      }

      // 3. Drain Media Vault upload queue (concurrency = 2)
      const queuedUploads = await listQueuedMediaUploads(user.uid);
      const runnable = queuedUploads.filter(
        (u) =>
          u.syncStatus === 'pending' ||
          u.syncStatus === 'syncing' ||
          (options?.includeFailedRecoverable && u.syncStatus === 'failed' && u.recoverableError)
      );

      let syncedMedia = 0;
      let cursor = 0;
      let stopped = false;

      const worker = async () => {
        while (cursor < runnable.length && !stopped) {
          if (signal.aborted || getWipeEpoch() !== epoch || !navigator.onLine) {
            stopped = true;
            return;
          }
          const item = runnable[cursor]!;
          cursor += 1;
          const outcome = await syncSingleQueuedMediaUpload(user, item, epoch, signal);
          if (outcome.status === 'synced') {
            syncedMedia += 1;
          } else if (outcome.status === 'auth_revoked') {
            stopped = true;
            return;
          } else if (outcome.status === 'retry_later' && !navigator.onLine) {
            stopped = true;
            return;
          }
        }
      };

      await Promise.all(Array.from({ length: Math.min(2, runnable.length) }, () => worker()));

      if (getWipeEpoch() === epoch) {
        publishOfflineBroadcast({ type: 'MEDIA_OFFLINE_UPDATED', userId: user.uid });
        emitSnapshot({ lastSyncedAt: Date.now() });
      }

      return {
        verified: true,
        syncedMedia,
        syncedPasswords: pwResult.syncedCount,
      };
    } finally {
      emitSnapshot({ syncing: false });
      await refreshPendingSyncCounts(user.uid).catch(() => undefined);
    }
  });

  return res ?? { verified: false, syncedMedia: 0, syncedPasswords: 0 };
}
