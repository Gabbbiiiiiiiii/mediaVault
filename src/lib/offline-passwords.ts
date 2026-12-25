'use client';

import type { User } from 'firebase/auth';
import {
  ApiClientError,
  createEncryptedPasswordEntry,
  deleteEncryptedPasswordEntry,
  fetchPasswordVault,
  isLikelyNetworkError,
  updateEncryptedPasswordEntry,
} from './api-client';
import type {
  PublicEncryptedPasswordEntry,
  PublicVaultConfig,
} from './password-handlers';
import {
  getWipeEpoch,
  idbGet,
  idbGetAllByUser,
  idbRequest,
  requestPersistentStorage,
  STORE_PW_OUTBOX,
  STORE_PW_VAULT,
  withGuardedWrite,
  type OfflinePasswordBlob,
  type OfflinePasswordOutboxRecord,
  type OfflinePasswordVaultCacheRecord,
} from './offline-db';
import {
  classifyAuthFailure,
  publishOfflineBroadcast,
  signOutAndWipeAll,
} from './offline-session';

const MAX_VAULT_PAGES = 10;

export function passwordOutboxKey(userId: string, entryId: string): string {
  return `${userId}:${entryId}`;
}

export interface CompactOutboxInput {
  userId: string;
  vaultId: string;
  vaultVersion: 1 | 2;
  entryId: string;
  op: 'create' | 'update' | 'delete';
  baseIv?: string;
  blob?: OfflinePasswordBlob;
  nowIso: string;
}

/**
 * Pure, deterministic compaction function for per-entry encrypted password mutations.
 *
 * Guarantees:
 * - `create` + `update` -> single `create` with latest encrypted blob & bumped `revision`.
 * - `create` + `delete`:
 *     - If NOT currently in-flight (`syncStatus !== 'syncing'`): returns `null` (drops cleanly).
 *     - If currently in-flight (`syncStatus === 'syncing'`): converts to `delete` with bumped `revision`
 *       so a concurrent in-flight POST cannot resurrect the deleted entry on the server!
 * - `update` + `update` -> single `update` preserving original `baseIv` for optimistic concurrency.
 * - `update` + `delete` -> single `delete` with bumped `revision`.
 */
export function compactPasswordOutboxRecord(
  existing: OfflinePasswordOutboxRecord | null,
  input: CompactOutboxInput
): OfflinePasswordOutboxRecord | null {
  const key = passwordOutboxKey(input.userId, input.entryId);

  if (!existing) {
    return {
      key,
      userId: input.userId,
      vaultId: input.vaultId,
      vaultVersion: input.vaultVersion,
      entryId: input.entryId,
      op: input.op,
      revision: 1,
      baseIv: input.op === 'update' ? input.baseIv : undefined,
      blob: input.op === 'delete' ? undefined : input.blob,
      queuedAt: input.nowIso,
      updatedAt: input.nowIso,
      syncStatus: 'pending',
      lastError: null,
    };
  }

  const nextRevision = existing.revision + 1;

  if (existing.op === 'create') {
    if (input.op === 'delete') {
      if (existing.syncStatus === 'syncing') {
        return {
          ...existing,
          op: 'delete',
          blob: undefined,
          baseIv: undefined,
          revision: nextRevision,
          updatedAt: input.nowIso,
          syncStatus: 'pending',
          lastError: null,
          conflictServerEntry: undefined,
        };
      }
      return null;
    }

    return {
      ...existing,
      vaultId: input.vaultId,
      vaultVersion: input.vaultVersion,
      op: 'create',
      blob: input.blob,
      revision: nextRevision,
      updatedAt: input.nowIso,
      syncStatus: 'pending',
      lastError: null,
      conflictServerEntry: undefined,
    };
  }

  if (existing.op === 'update') {
    if (input.op === 'delete') {
      return {
        ...existing,
        vaultId: input.vaultId,
        vaultVersion: input.vaultVersion,
        op: 'delete',
        blob: undefined,
        revision: nextRevision,
        updatedAt: input.nowIso,
        syncStatus: 'pending',
        lastError: null,
        conflictServerEntry: undefined,
      };
    }

    return {
      ...existing,
      vaultId: input.vaultId,
      vaultVersion: input.vaultVersion,
      op: 'update',
      // Preserve the original server IV unless caller explicitly supplied a resolved baseIv (e.g. conflict resolution)
      baseIv: input.baseIv ?? existing.baseIv,
      blob: input.blob,
      revision: nextRevision,
      updatedAt: input.nowIso,
      syncStatus: 'pending',
      lastError: null,
      conflictServerEntry: undefined,
    };
  }

  // existing.op === 'delete'
  return {
    ...existing,
    vaultId: input.vaultId,
    vaultVersion: input.vaultVersion,
    op: input.op,
    baseIv: input.op === 'update' ? input.baseIv : undefined,
    blob: input.op === 'delete' ? undefined : input.blob,
    revision: nextRevision,
    updatedAt: input.nowIso,
    syncStatus: 'pending',
    lastError: null,
    conflictServerEntry: undefined,
  };
}

/**
 * Pure read-time merge of server-confirmed `password_vault_cache` + local `password_outbox`.
 * Never mutates the server snapshot in place, preventing race conditions with background refreshes.
 */
export function mergeEncryptedVaultWithOutbox(
  cache: OfflinePasswordVaultCacheRecord | null,
  outbox: OfflinePasswordOutboxRecord[]
): {
  configured: boolean;
  config: PublicVaultConfig | null;
  entries: PublicEncryptedPasswordEntry[];
  totalCount: number;
  outboxByEntryId: Map<string, OfflinePasswordOutboxRecord>;
  pendingCount: number;
  conflictOps: OfflinePasswordOutboxRecord[];
  failedOps: OfflinePasswordOutboxRecord[];
} {
  const outboxByEntryId = new Map<string, OfflinePasswordOutboxRecord>();
  const conflictOps: OfflinePasswordOutboxRecord[] = [];
  const failedOps: OfflinePasswordOutboxRecord[] = [];

  for (const op of outbox) {
    outboxByEntryId.set(op.entryId, op);
    if (op.syncStatus === 'conflict') conflictOps.push(op);
    else if (op.syncStatus === 'failed') failedOps.push(op);
  }

  if (!cache || !cache.configured || !cache.config) {
    return {
      configured: false,
      config: null,
      entries: [],
      totalCount: 0,
      outboxByEntryId,
      pendingCount: outbox.length,
      conflictOps,
      failedOps,
    };
  }

  const effectiveEntries: PublicEncryptedPasswordEntry[] = [];
  const seenIds = new Set<string>();

  for (const entry of cache.entries) {
    const op = outboxByEntryId.get(entry.id);
    if (!op || op.vaultId !== cache.config.vaultId) {
      effectiveEntries.push(entry);
      seenIds.add(entry.id);
      continue;
    }

    if (op.op === 'delete') {
      seenIds.add(entry.id);
      continue;
    }

    if (op.blob) {
      effectiveEntries.push({
        id: entry.id,
        vaultId: op.blob.vaultId,
        iv: op.blob.iv,
        ciphertext: op.blob.ciphertext,
        version: op.blob.version,
        createdAt: entry.createdAt,
        updatedAt: op.updatedAt,
      });
      seenIds.add(entry.id);
    } else {
      effectiveEntries.push(entry);
      seenIds.add(entry.id);
    }
  }

  // Prepend offline-created entries not yet in server cache
  const createdOps = outbox
    .filter(
      (op) =>
        op.op === 'create' &&
        op.blob &&
        op.vaultId === cache.config!.vaultId &&
        !seenIds.has(op.entryId)
    )
    .sort((a, b) => Date.parse(b.queuedAt) - Date.parse(a.queuedAt));

  for (const op of createdOps) {
    effectiveEntries.unshift({
      id: op.blob!.id,
      vaultId: op.blob!.vaultId,
      iv: op.blob!.iv,
      ciphertext: op.blob!.ciphertext,
      version: op.blob!.version,
      createdAt: op.queuedAt,
      updatedAt: op.updatedAt,
    });
  }

  return {
    configured: true,
    config: cache.config,
    entries: effectiveEntries,
    totalCount: effectiveEntries.length,
    outboxByEntryId,
    pendingCount: outbox.length,
    conflictOps,
    failedOps,
  };
}

export async function readOfflinePasswordVaultCache(
  userId: string
): Promise<OfflinePasswordVaultCacheRecord | null> {
  return idbGet<OfflinePasswordVaultCacheRecord>(STORE_PW_VAULT, userId);
}

export async function listPasswordOutbox(
  userId: string
): Promise<OfflinePasswordOutboxRecord[]> {
  const rows = await idbGetAllByUser<OfflinePasswordOutboxRecord>(STORE_PW_OUTBOX, userId);
  rows.sort((a, b) => Date.parse(a.queuedAt) - Date.parse(b.queuedAt));
  return rows;
}

export async function getMergedOfflinePasswordVault(userId: string) {
  const [cache, outbox] = await Promise.all([
    readOfflinePasswordVaultCache(userId),
    listPasswordOutbox(userId),
  ]);
  return mergeEncryptedVaultWithOutbox(cache, outbox);
}

/**
 * Persists a strictly server-confirmed, ciphertext-only Password Vault snapshot in IndexedDB.
 * NEVER stores plaintext passwords, Master Passphrases, or unwrapped DEKs.
 */
export async function saveEncryptedPasswordVaultSnapshot(params: {
  userId: string;
  configured: boolean;
  config: PublicVaultConfig | null;
  entries: PublicEncryptedPasswordEntry[];
  totalCount: number;
}): Promise<void> {
  const epoch = getWipeEpoch();
  await requestPersistentStorage();
  const record: OfflinePasswordVaultCacheRecord = {
    userId: params.userId,
    configured: params.configured,
    config: params.config,
    entries: params.entries,
    totalCount: params.totalCount,
    syncedAt: Date.now(),
  };
  await withGuardedWrite([STORE_PW_VAULT], epoch, async (tx) => {
    tx.objectStore(STORE_PW_VAULT).put(record);
  });
  publishOfflineBroadcast({ type: 'PASSWORD_OFFLINE_UPDATED', userId: params.userId });
}

/**
 * Immediately clears cached encrypted Password Vault data & outbox for `userId`
 * (used after Emergency Wipe or explicit user toggle off).
 */
export async function clearOfflinePasswordVaultForUser(userId: string): Promise<void> {
  const epoch = getWipeEpoch();
  await withGuardedWrite([STORE_PW_VAULT, STORE_PW_OUTBOX], epoch, async (tx) => {
    tx.objectStore(STORE_PW_VAULT).delete(userId);
    const outboxStore = tx.objectStore(STORE_PW_OUTBOX);
    const keys = (await idbRequest(
      outboxStore.index('by_user').getAllKeys(IDBKeyRange.only(userId))
    )) as IDBValidKey[];
    for (const k of keys) {
      outboxStore.delete(k);
    }
  });
  publishOfflineBroadcast({ type: 'PASSWORD_OFFLINE_UPDATED', userId });
}

/**
 * Fetches ALL paginated ciphertext pages from `/api/passwords` (up to MAX_VAULT_PAGES = 1000 cap)
 * and updates `password_vault_cache` cleanly.
 */
export async function refreshEncryptedPasswordVaultCache(
  user: User
): Promise<OfflinePasswordVaultCacheRecord | null> {
  const firstPage = await fetchPasswordVault(user, { limit: 100 });
  if (!firstPage.configured || !firstPage.config) {
    await saveEncryptedPasswordVaultSnapshot({
      userId: user.uid,
      configured: false,
      config: null,
      entries: [],
      totalCount: 0,
    });
    return readOfflinePasswordVaultCache(user.uid);
  }

  const allEntries: PublicEncryptedPasswordEntry[] = [...firstPage.entries];
  let cursor = firstPage.nextCursor;
  let pages = 1;
  while (cursor && pages < MAX_VAULT_PAGES) {
    const nextPage = await fetchPasswordVault(user, { limit: 100, cursor });
    if (!nextPage.configured || nextPage.config?.vaultId !== firstPage.config.vaultId) {
      throw new Error('Password Vault changed while caching snapshot');
    }
    allEntries.push(...nextPage.entries);
    cursor = nextPage.nextCursor;
    pages += 1;
  }

  await saveEncryptedPasswordVaultSnapshot({
    userId: user.uid,
    configured: true,
    config: firstPage.config,
    entries: allEntries,
    totalCount: firstPage.totalCount,
  });

  return readOfflinePasswordVaultCache(user.uid);
}

/**
 * Immediately reconciles a successful ONLINE Password Vault mutation into `password_vault_cache`
 * (only if the user has already cached the vault on this device) so going offline seconds later
 * always reflects the latest server-confirmed ciphertexts and config.
 */
export async function applyOnlinePasswordMutationToCache(params: {
  userId: string;
  type: 'upsert_entry' | 'delete_entry' | 'update_config';
  entry?: PublicEncryptedPasswordEntry;
  entryId?: string;
  config?: PublicVaultConfig;
}): Promise<void> {
  const epoch = getWipeEpoch();
  await withGuardedWrite([STORE_PW_VAULT], epoch, async (tx) => {
    const store = tx.objectStore(STORE_PW_VAULT);
    const existing = (await idbRequest(store.get(params.userId))) as
      | OfflinePasswordVaultCacheRecord
      | undefined;
    if (!existing) return;

    if (params.type === 'update_config' && params.config) {
      store.put({
        ...existing,
        configured: true,
        config: params.config,
        syncedAt: Date.now(),
      });
      return;
    }

    if (params.type === 'upsert_entry' && params.entry) {
      const idx = existing.entries.findIndex((e) => e.id === params.entry!.id);
      const nextEntries =
        idx >= 0
          ? existing.entries.map((e, i) => (i === idx ? params.entry! : e))
          : [params.entry, ...existing.entries];
      store.put({
        ...existing,
        entries: nextEntries,
        totalCount: nextEntries.length,
        syncedAt: Date.now(),
      });
      return;
    }

    if (params.type === 'delete_entry' && params.entryId) {
      const nextEntries = existing.entries.filter((e) => e.id !== params.entryId);
      store.put({
        ...existing,
        entries: nextEntries,
        totalCount: nextEntries.length,
        syncedAt: Date.now(),
      });
    }
  });
  publishOfflineBroadcast({ type: 'PASSWORD_OFFLINE_UPDATED', userId: params.userId });
}

/**
 * Atomically enqueues a client-encrypted Password Vault mutation into `password_outbox`.
 * Never stores plaintext — expects an already AES-256-GCM encrypted `OfflinePasswordBlob`.
 */
export async function enqueueOfflinePasswordMutation(params: {
  userId: string;
  vaultId: string;
  vaultVersion: 1 | 2;
  entryId: string;
  op: 'create' | 'update' | 'delete';
  baseIv?: string;
  blob?: OfflinePasswordBlob;
}): Promise<OfflinePasswordOutboxRecord | null> {
  const epoch = getWipeEpoch();
  await requestPersistentStorage();
  const key = passwordOutboxKey(params.userId, params.entryId);
  const nowIso = new Date().toISOString();

  const result = await withGuardedWrite([STORE_PW_OUTBOX], epoch, async (tx) => {
    const store = tx.objectStore(STORE_PW_OUTBOX);
    const existing = ((await idbRequest(store.get(key))) as
      | OfflinePasswordOutboxRecord
      | undefined) ?? null;

    const compacted = compactPasswordOutboxRecord(existing, {
      ...params,
      nowIso,
    });

    if (!compacted) {
      store.delete(key);
      return null;
    }
    store.put(compacted);
    return compacted;
  });

  publishOfflineBroadcast({ type: 'PASSWORD_OFFLINE_UPDATED', userId: params.userId });
  return result;
}

export async function discardPasswordOutboxItem(
  userId: string,
  entryId: string
): Promise<void> {
  const epoch = getWipeEpoch();
  const key = passwordOutboxKey(userId, entryId);
  await withGuardedWrite([STORE_PW_OUTBOX], epoch, async (tx) => {
    tx.objectStore(STORE_PW_OUTBOX).delete(key);
  });
  publishOfflineBroadcast({ type: 'PASSWORD_OFFLINE_UPDATED', userId });
}

export interface PasswordSyncResult {
  syncedCount: number;
  failedCount: number;
  conflictCount: number;
  epochMismatch: boolean;
  rateLimited: boolean;
  abortedForAuth: boolean;
}

/**
 * Drains `password_outbox` sequentially in `queuedAt` order (works even while Password Vault
 * is locked because blobs are already AES-256-GCM encrypted and AAD-bound).
 *
 * Uses revision compare-and-swap (CAS) so edits made while an HTTP request is in flight are
 * NEVER lost, and preserves `quarantinedConfig` on `VAULT_EPOCH_MISMATCH` so encrypted drafts
 * are never orphaned.
 */
export async function syncPasswordOutbox(
  user: User,
  signal?: AbortSignal
): Promise<PasswordSyncResult> {
  const result: PasswordSyncResult = {
    syncedCount: 0,
    failedCount: 0,
    conflictCount: 0,
    epochMismatch: false,
    rateLimited: false,
    abortedForAuth: false,
  };

  const epoch = getWipeEpoch();
  const cacheSnapshot = await readOfflinePasswordVaultCache(user.uid);
  const allOps = await listPasswordOutbox(user.uid);
  const runnable = allOps.filter(
    (op) => op.syncStatus === 'pending' || op.syncStatus === 'syncing'
  );

  for (const op of runnable) {
    if (signal?.aborted || getWipeEpoch() !== epoch) break;

    const snapRevision = op.revision;

    // Mark syncing
    await withGuardedWrite([STORE_PW_OUTBOX], epoch, async (tx) => {
      const store = tx.objectStore(STORE_PW_OUTBOX);
      const cur = (await idbRequest(store.get(op.key))) as
        | OfflinePasswordOutboxRecord
        | undefined;
      if (!cur || cur.revision !== snapRevision) return;
      store.put({ ...cur, syncStatus: 'syncing', lastError: null });
    });

    try {
      let confirmedEntry: PublicEncryptedPasswordEntry | null = null;
      let deletedEntryId: string | null = null;

      if (op.op === 'create' && op.blob) {
        const res = await createEncryptedPasswordEntry(user, op.blob);
        confirmedEntry = res.entry;
      } else if (op.op === 'update' && op.blob) {
        const res = await updateEncryptedPasswordEntry(user, op.entryId, {
          vaultId: op.blob.vaultId,
          iv: op.blob.iv,
          ciphertext: op.blob.ciphertext,
          version: op.blob.version,
          expectedIv: op.baseIv,
        });
        confirmedEntry = res.entry;
      } else if (op.op === 'delete') {
        try {
          await deleteEncryptedPasswordEntry(user, op.entryId, {
            vaultId: op.vaultId,
            version: op.vaultVersion,
          });
        } catch (delErr) {
          // 404 on DELETE is idempotent success (already deleted on another device)
          if (!(delErr instanceof ApiClientError && delErr.status === 404)) {
            throw delErr;
          }
        }
        deletedEntryId = op.entryId;
      }

      // Revision CAS: remove outbox item ONLY if user didn't modify it while in flight
      await withGuardedWrite([STORE_PW_OUTBOX, STORE_PW_VAULT], epoch, async (tx) => {
        const outboxStore = tx.objectStore(STORE_PW_OUTBOX);
        const vaultStore = tx.objectStore(STORE_PW_VAULT);

        const cur = (await idbRequest(outboxStore.get(op.key))) as
          | OfflinePasswordOutboxRecord
          | undefined;

        if (cur) {
          if (cur.revision === snapRevision) {
            outboxStore.delete(op.key);
          } else if (op.op === 'create' && confirmedEntry && cur.op === 'create') {
            // User edited a newly created offline entry while POST was in flight -> promote to PATCH!
            outboxStore.put({
              ...cur,
              op: 'update',
              baseIv: confirmedEntry.iv,
              syncStatus: 'pending',
              lastError: null,
            });
          } else if (cur.revision > snapRevision) {
            outboxStore.put({ ...cur, syncStatus: 'pending' });
          }
        }

        // Update server-confirmed baseline cache
        const cachedVault = (await idbRequest(vaultStore.get(user.uid))) as
          | OfflinePasswordVaultCacheRecord
          | undefined;
        if (cachedVault && cachedVault.configured) {
          if (confirmedEntry) {
            const idx = cachedVault.entries.findIndex((e) => e.id === confirmedEntry!.id);
            const nextEntries =
              idx >= 0
                ? cachedVault.entries.map((e, i) => (i === idx ? confirmedEntry! : e))
                : [confirmedEntry, ...cachedVault.entries];
            vaultStore.put({
              ...cachedVault,
              entries: nextEntries,
              totalCount: nextEntries.length,
              syncedAt: Date.now(),
            });
          } else if (deletedEntryId) {
            const nextEntries = cachedVault.entries.filter((e) => e.id !== deletedEntryId);
            vaultStore.put({
              ...cachedVault,
              entries: nextEntries,
              totalCount: nextEntries.length,
              syncedAt: Date.now(),
            });
          }
        }
      });

      result.syncedCount += 1;
    } catch (err) {
      const authClass = classifyAuthFailure(err);
      if (authClass === 'hard_auth_rejected') {
        result.abortedForAuth = true;
        await signOutAndWipeAll('Your session expired or was revoked. Offline vault data was cleared.');
        return result;
      }

      if (isLikelyNetworkError(err)) {
        // Revert to pending for next reconnect
        await withGuardedWrite([STORE_PW_OUTBOX], epoch, async (tx) => {
          const store = tx.objectStore(STORE_PW_OUTBOX);
          const cur = (await idbRequest(store.get(op.key))) as
            | OfflinePasswordOutboxRecord
            | undefined;
          if (!cur || cur.revision !== snapRevision) return;
          store.put({ ...cur, syncStatus: 'pending' });
        });
        break;
      }

      if (err instanceof ApiClientError) {
        if (err.status === 429) {
          result.rateLimited = true;
          await withGuardedWrite([STORE_PW_OUTBOX], epoch, async (tx) => {
            const store = tx.objectStore(STORE_PW_OUTBOX);
            const cur = (await idbRequest(store.get(op.key))) as
              | OfflinePasswordOutboxRecord
              | undefined;
            if (!cur || cur.revision !== snapRevision) return;
            store.put({ ...cur, syncStatus: 'pending' });
          });
          break;
        }

        if (err.code === 'ENTRY_VERSION_CONFLICT') {
          result.conflictCount += 1;
          await withGuardedWrite([STORE_PW_OUTBOX], epoch, async (tx) => {
            const store = tx.objectStore(STORE_PW_OUTBOX);
            const cur = (await idbRequest(store.get(op.key))) as
              | OfflinePasswordOutboxRecord
              | undefined;
            if (!cur || cur.revision !== snapRevision) return;
            store.put({
              ...cur,
              syncStatus: 'conflict',
              lastError: 'Updated on another device while you were offline.',
              conflictServerEntry: err.serverEntry,
            });
          });
          continue;
        }

        if (err.code === 'VAULT_EPOCH_MISMATCH' || err.code === 'VAULT_NOT_CONFIGURED') {
          result.epochMismatch = true;
          result.failedCount += 1;
          // Quarantine all remaining ops for this stale vaultId & preserve old config so drafts remain inspectable
          await withGuardedWrite([STORE_PW_OUTBOX], epoch, async (tx) => {
            const store = tx.objectStore(STORE_PW_OUTBOX);
            for (const candidate of runnable) {
              const cur = (await idbRequest(store.get(candidate.key))) as
                | OfflinePasswordOutboxRecord
                | undefined;
              if (!cur || cur.vaultId !== op.vaultId) continue;
              store.put({
                ...cur,
                syncStatus: 'failed',
                lastError:
                  'Your Password Vault was reset or upgraded on another device. Review or discard this offline change.',
                quarantinedConfig: cur.quarantinedConfig ?? cacheSnapshot?.config ?? null,
              });
            }
          });
          break;
        }

        // Other permanent API error (404 on update, 413 limit, 409 conflict, 422 validation)
        result.failedCount += 1;
        await withGuardedWrite([STORE_PW_OUTBOX], epoch, async (tx) => {
          const store = tx.objectStore(STORE_PW_OUTBOX);
          const cur = (await idbRequest(store.get(op.key))) as
            | OfflinePasswordOutboxRecord
            | undefined;
          if (!cur || cur.revision !== snapRevision) return;
          store.put({
            ...cur,
            syncStatus: 'failed',
            lastError:
              err.status === 404
                ? 'This password card was deleted on another device while you were offline.'
                : err.message,
          });
        });
        continue;
      }

      // Unknown transient failure -> leave pending
      await withGuardedWrite([STORE_PW_OUTBOX], epoch, async (tx) => {
        const store = tx.objectStore(STORE_PW_OUTBOX);
        const cur = (await idbRequest(store.get(op.key))) as
          | OfflinePasswordOutboxRecord
          | undefined;
        if (!cur || cur.revision !== snapRevision) return;
        store.put({ ...cur, syncStatus: 'pending' });
      });
    }
  }

  // Only refresh server password cache if user already opted into/cached Password Vault on this device
  // AND no epoch-mismatch quarantine exists (so we never overwrite quarantined config!).
  const remainingOutbox = await listPasswordOutbox(user.uid);
  const hasQuarantined = remainingOutbox.some((o) => Boolean(o.quarantinedConfig));
  if (
    cacheSnapshot?.configured &&
    !hasQuarantined &&
    !result.rateLimited &&
    !result.abortedForAuth &&
    !signal?.aborted &&
    getWipeEpoch() === epoch
  ) {
    await refreshEncryptedPasswordVaultCache(user).catch(() => undefined);
  }

  publishOfflineBroadcast({ type: 'PASSWORD_OFFLINE_UPDATED', userId: user.uid });
  return result;
}
