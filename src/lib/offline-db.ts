'use client';

import type { PublicMediaItem } from './media-handlers';
import type { QuotaSummary } from './media-repo';
import type {
  PublicEncryptedPasswordEntry,
  PublicVaultConfig,
} from './password-handlers';

export const OFFLINE_DB_NAME = 'mediavault-offline-v1';
export const OFFLINE_DB_VERSION = 1;

export const STORE_SESSIONS = 'offline_sessions';
export const STORE_MEDIA_ITEMS = 'media_items_cache';
export const STORE_QUOTA = 'user_quota_cache';
export const STORE_MEDIA_THUMBS = 'media_thumbnails';
export const STORE_MEDIA_SAVED = 'media_saved_files';
export const STORE_UPLOAD_QUEUE = 'media_upload_queue';
export const STORE_PW_VAULT = 'password_vault_cache';
export const STORE_PW_OUTBOX = 'password_outbox';

export const ALL_OFFLINE_STORES = [
  STORE_SESSIONS,
  STORE_MEDIA_ITEMS,
  STORE_QUOTA,
  STORE_MEDIA_THUMBS,
  STORE_MEDIA_SAVED,
  STORE_UPLOAD_QUEUE,
  STORE_PW_VAULT,
  STORE_PW_OUTBOX,
] as const;

export type OfflineStoreName = (typeof ALL_OFFLINE_STORES)[number];

export interface OfflineSessionRecord {
  uid: string;
  email: string | null;
  verifiedAt: number;
  expiresAt: number;
}

export interface CachedMediaItemRecord {
  key: string; // `${userId}:${id}`
  userId: string;
  id: string;
  status: PublicMediaItem['status'];
  category: PublicMediaItem['category'];
  createdAtMs: number;
  fileSize: number;
  item: Omit<PublicMediaItem, 'thumbnailUrl'>;
  cachedAt: number;
}

export interface CachedQuotaRecord {
  userId: string;
  quota: QuotaSummary;
  updatedAt: number;
}

export interface CachedThumbnailRecord {
  key: string; // `${userId}:${mediaId}`
  userId: string;
  mediaId: string;
  blob: Blob;
  byteSize: number;
  lastAccessedAt: number;
}

export interface SavedMediaFileRecord {
  key: string; // `${userId}:${mediaId}`
  userId: string;
  mediaId: string;
  item: Omit<PublicMediaItem, 'thumbnailUrl'>;
  blob: Blob;
  byteSize: number;
  savedAt: number;
}

export type QueuedUploadSyncStatus = 'pending' | 'syncing' | 'failed';

export interface OfflineQueuedUploadRecord {
  localId: string; // UUID (also used as idempotent server mediaId)
  serverMediaId: string;
  userId: string;
  originalName: string;
  mimeType: string;
  category: PublicMediaItem['category'];
  fileSize: number;
  width: number | null;
  height: number | null;
  durationMs: number | null;
  fileBlob: Blob;
  thumbBlob: Blob | null;
  createdAt: string;
  syncStatus: QueuedUploadSyncStatus;
  retryCount: number;
  lastError: string | null;
  recoverableError: boolean;
}

export interface OfflinePasswordVaultCacheRecord {
  userId: string;
  configured: boolean;
  config: PublicVaultConfig | null;
  entries: PublicEncryptedPasswordEntry[];
  totalCount: number;
  syncedAt: number;
}

export type PasswordOutboxOp = 'create' | 'update' | 'delete';
export type PasswordOutboxStatus = 'pending' | 'syncing' | 'failed' | 'conflict';

export interface OfflinePasswordBlob {
  id: string;
  vaultId: string;
  iv: string;
  ciphertext: string;
  version: 1 | 2;
}

export interface OfflinePasswordOutboxRecord {
  key: string; // `${userId}:${entryId}`
  userId: string;
  vaultId: string;
  vaultVersion: 1 | 2;
  entryId: string;
  op: PasswordOutboxOp;
  revision: number;
  baseIv?: string;
  blob?: OfflinePasswordBlob;
  queuedAt: string;
  updatedAt: string;
  syncStatus: PasswordOutboxStatus;
  lastError: string | null;
  conflictServerEntry?: PublicEncryptedPasswordEntry;
  quarantinedConfig?: PublicVaultConfig | null;
}

export interface OfflineStorageStats {
  thumbnailBytes: number;
  thumbnailCount: number;
  savedFileBytes: number;
  savedFileCount: number;
  queuedUploadBytes: number;
  queuedUploadCount: number;
  pendingPasswordOps: number;
  passwordCachedCount: number;
  hasPasswordCache: boolean;
  totalBytes: number;
  browserUsageBytes: number | null;
  browserQuotaBytes: number | null;
}

let dbPromise: Promise<IDBDatabase | null> | null = null;
let openDbInstance: IDBDatabase | null = null;

// Monotonic wipe epoch + active AbortController so in-flight writes can never resurrect data after sign-out
let wipeEpoch = 0;
let activeSessionController = new AbortController();

export function getWipeEpoch(): number {
  return wipeEpoch;
}

export function getActiveOfflineSignal(): AbortSignal {
  return activeSessionController.signal;
}

export function bumpWipeEpoch(): number {
  wipeEpoch += 1;
  activeSessionController.abort();
  activeSessionController = new AbortController();
  return wipeEpoch;
}

export function isIndexedDbAvailable(): boolean {
  return typeof indexedDB !== 'undefined' && indexedDB !== null;
}

export function closeOfflineDb(): void {
  if (openDbInstance) {
    try {
      openDbInstance.close();
    } catch {
      // Ignore close errors
    }
    openDbInstance = null;
  }
  dbPromise = null;
}

export async function openOfflineDb(): Promise<IDBDatabase | null> {
  if (!isIndexedDbAvailable()) return null;
  if (openDbInstance) return openDbInstance;
  if (dbPromise) return dbPromise;

  dbPromise = new Promise<IDBDatabase | null>((resolve) => {
    try {
      const req = indexedDB.open(OFFLINE_DB_NAME, OFFLINE_DB_VERSION);

      req.onupgradeneeded = () => {
        const db = req.result;

        if (!db.objectStoreNames.contains(STORE_SESSIONS)) {
          db.createObjectStore(STORE_SESSIONS, { keyPath: 'uid' });
        }
        if (!db.objectStoreNames.contains(STORE_MEDIA_ITEMS)) {
          const store = db.createObjectStore(STORE_MEDIA_ITEMS, { keyPath: 'key' });
          store.createIndex('by_user', 'userId', { unique: false });
          store.createIndex('by_user_status', ['userId', 'status'], { unique: false });
        }
        if (!db.objectStoreNames.contains(STORE_QUOTA)) {
          db.createObjectStore(STORE_QUOTA, { keyPath: 'userId' });
        }
        if (!db.objectStoreNames.contains(STORE_MEDIA_THUMBS)) {
          const store = db.createObjectStore(STORE_MEDIA_THUMBS, { keyPath: 'key' });
          store.createIndex('by_user', 'userId', { unique: false });
          store.createIndex('by_user_accessed', ['userId', 'lastAccessedAt'], { unique: false });
        }
        if (!db.objectStoreNames.contains(STORE_MEDIA_SAVED)) {
          const store = db.createObjectStore(STORE_MEDIA_SAVED, { keyPath: 'key' });
          store.createIndex('by_user', 'userId', { unique: false });
        }
        if (!db.objectStoreNames.contains(STORE_UPLOAD_QUEUE)) {
          const store = db.createObjectStore(STORE_UPLOAD_QUEUE, { keyPath: 'localId' });
          store.createIndex('by_user', 'userId', { unique: false });
        }
        if (!db.objectStoreNames.contains(STORE_PW_VAULT)) {
          db.createObjectStore(STORE_PW_VAULT, { keyPath: 'userId' });
        }
        if (!db.objectStoreNames.contains(STORE_PW_OUTBOX)) {
          const store = db.createObjectStore(STORE_PW_OUTBOX, { keyPath: 'key' });
          store.createIndex('by_user', 'userId', { unique: false });
        }
      };

      req.onsuccess = () => {
        const db = req.result;
        db.onversionchange = () => {
          closeOfflineDb();
        };
        db.onclose = () => {
          if (openDbInstance === db) {
            openDbInstance = null;
            dbPromise = null;
          }
        };
        openDbInstance = db;
        resolve(db);
      };

      req.onerror = () => {
        dbPromise = null;
        resolve(null);
      };

      req.onblocked = () => {
        dbPromise = null;
        resolve(null);
      };
    } catch {
      dbPromise = null;
      resolve(null);
    }
  });

  return dbPromise;
}

export function idbRequest<T>(req: IDBRequest<T>): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error ?? new Error('IndexedDB request failed'));
  });
}

export function idbTransactionDone(tx: IDBTransaction): Promise<void> {
  return new Promise<void>((resolve, reject) => {
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error ?? new Error('IndexedDB transaction failed'));
    tx.onabort = () => reject(tx.error ?? new Error('IndexedDB transaction aborted'));
  });
}

/**
 * Executes a guarded readwrite transaction that aborts immediately if `wipeEpoch`
 * advanced since the caller started preparing its write (prevents sign-out resurrection).
 */
export async function withGuardedWrite<T>(
  stores: OfflineStoreName[],
  expectedEpoch: number,
  fn: (tx: IDBTransaction) => Promise<T>
): Promise<T | null> {
  if (expectedEpoch !== wipeEpoch) return null;
  const db = await openOfflineDb();
  if (!db || expectedEpoch !== wipeEpoch) return null;

  const tx = db.transaction(stores, 'readwrite');
  if (expectedEpoch !== wipeEpoch) {
    try {
      tx.abort();
    } catch {
      // Already inactive
    }
    return null;
  }

  const result = await fn(tx);
  if (expectedEpoch !== wipeEpoch) {
    try {
      tx.abort();
    } catch {
      // Ignore if already committed; a concurrent wipe will clear all stores
    }
    return null;
  }
  await idbTransactionDone(tx);
  return result;
}

export async function idbGet<T>(storeName: OfflineStoreName, key: IDBValidKey): Promise<T | null> {
  const db = await openOfflineDb();
  if (!db) return null;
  const tx = db.transaction(storeName, 'readonly');
  const val = await idbRequest(tx.objectStore(storeName).get(key));
  return (val as T | undefined) ?? null;
}

export async function idbGetAllByUser<T>(
  storeName: OfflineStoreName,
  userId: string
): Promise<T[]> {
  const db = await openOfflineDb();
  if (!db) return [];
  const tx = db.transaction(storeName, 'readonly');
  const store = tx.objectStore(storeName);
  if (store.indexNames.contains('by_user')) {
    const res = await idbRequest(store.index('by_user').getAll(IDBKeyRange.only(userId)));
    return (res as T[]) ?? [];
  }
  const all = (await idbRequest(store.getAll())) as T[];
  return all ?? [];
}

/**
 * Unconditionally wipes EVERY offline store (never depends on knowing `user.uid`
 * and uses store `.clear()` so open handles in other tabs never cause `deleteDatabase` hangs).
 */
export async function wipeAllOfflineData(): Promise<void> {
  bumpWipeEpoch();
  const db = await openOfflineDb();
  if (!db) return;
  try {
    const storeNames = Array.from(db.objectStoreNames);
    if (storeNames.length === 0) return;
    const tx = db.transaction(storeNames, 'readwrite');
    for (const name of storeNames) {
      tx.objectStore(name).clear();
    }
    await idbTransactionDone(tx);
  } catch {
    // Fallback: close and request database deletion
    closeOfflineDb();
    try {
      indexedDB.deleteDatabase(OFFLINE_DB_NAME);
    } catch {
      // Best-effort
    }
  }
}

/**
 * Purges offline records belonging to any UID other than `activeUid` so shared devices
 * never retain orphaned data from a prior user session.
 */
export async function purgeOtherUsersOfflineData(activeUid: string): Promise<void> {
  const db = await openOfflineDb();
  if (!db) return;
  const epoch = getWipeEpoch();

  await withGuardedWrite([...ALL_OFFLINE_STORES], epoch, async (tx) => {
    const sessionsStore = tx.objectStore(STORE_SESSIONS);
    const sessions = (await idbRequest(sessionsStore.getAll())) as OfflineSessionRecord[];
    for (const s of sessions) {
      if (s.uid !== activeUid) sessionsStore.delete(s.uid);
    }

    const userKeyedStores: OfflineStoreName[] = [STORE_QUOTA, STORE_PW_VAULT];
    for (const name of userKeyedStores) {
      const store = tx.objectStore(name);
      const keys = await idbRequest(store.getAllKeys());
      for (const k of keys) {
        if (k !== activeUid) store.delete(k);
      }
    }

    const indexedStores: OfflineStoreName[] = [
      STORE_MEDIA_ITEMS,
      STORE_MEDIA_THUMBS,
      STORE_MEDIA_SAVED,
      STORE_UPLOAD_QUEUE,
      STORE_PW_OUTBOX,
    ];
    for (const name of indexedStores) {
      const store = tx.objectStore(name);
      const all = (await idbRequest(store.getAll())) as Array<{
        userId?: string;
        key?: string;
        localId?: string;
      }>;
      for (const row of all) {
        if (row.userId && row.userId !== activeUid) {
          const pk = name === STORE_UPLOAD_QUEUE ? row.localId : row.key;
          if (pk) store.delete(pk);
        }
      }
    }
  });
}

/**
 * Clears cached thumbnails, media metadata, and pinned saved files for `userId`
 * while preserving unsynced offline uploads and unsynced password mutations.
 */
export async function clearOfflineMediaCacheForUser(userId: string): Promise<void> {
  const epoch = getWipeEpoch();
  await withGuardedWrite(
    [STORE_MEDIA_ITEMS, STORE_MEDIA_THUMBS, STORE_MEDIA_SAVED],
    epoch,
    async (tx) => {
      for (const name of [STORE_MEDIA_ITEMS, STORE_MEDIA_THUMBS, STORE_MEDIA_SAVED] as const) {
        const store = tx.objectStore(name);
        const rows = (await idbRequest(
          store.index('by_user').getAllKeys(IDBKeyRange.only(userId))
        )) as IDBValidKey[];
        for (const k of rows) {
          store.delete(k);
        }
      }
    }
  );
}

export async function requestPersistentStorage(): Promise<boolean> {
  if (typeof navigator === 'undefined' || !navigator.storage?.persist) return false;
  try {
    const already = navigator.storage.persisted ? await navigator.storage.persisted() : false;
    if (already) return true;
    return await navigator.storage.persist();
  } catch {
    return false;
  }
}

export async function getOfflineStorageStats(userId: string): Promise<OfflineStorageStats> {
  const [thumbs, saved, uploads, pwVault, pwOutbox, estimate] = await Promise.all([
    idbGetAllByUser<CachedThumbnailRecord>(STORE_MEDIA_THUMBS, userId),
    idbGetAllByUser<SavedMediaFileRecord>(STORE_MEDIA_SAVED, userId),
    idbGetAllByUser<OfflineQueuedUploadRecord>(STORE_UPLOAD_QUEUE, userId),
    idbGet<OfflinePasswordVaultCacheRecord>(STORE_PW_VAULT, userId),
    idbGetAllByUser<OfflinePasswordOutboxRecord>(STORE_PW_OUTBOX, userId),
    typeof navigator !== 'undefined' && navigator.storage?.estimate
      ? navigator.storage.estimate().catch(() => null)
      : Promise.resolve(null),
  ]);

  const thumbnailBytes = thumbs.reduce((sum, r) => sum + (r.byteSize || 0), 0);
  const savedFileBytes = saved.reduce((sum, r) => sum + (r.byteSize || 0), 0);
  const queuedUploadBytes = uploads.reduce(
    (sum, r) => sum + (r.fileSize || 0) + (r.thumbBlob?.size ?? 0),
    0
  );

  return {
    thumbnailBytes,
    thumbnailCount: thumbs.length,
    savedFileBytes,
    savedFileCount: saved.length,
    queuedUploadBytes,
    queuedUploadCount: uploads.length,
    pendingPasswordOps: pwOutbox.length,
    passwordCachedCount: pwVault?.entries.length ?? 0,
    hasPasswordCache: Boolean(pwVault && pwVault.configured),
    totalBytes: thumbnailBytes + savedFileBytes + queuedUploadBytes,
    browserUsageBytes: typeof estimate?.usage === 'number' ? estimate.usage : null,
    browserQuotaBytes: typeof estimate?.quota === 'number' ? estimate.quota : null,
  };
}
