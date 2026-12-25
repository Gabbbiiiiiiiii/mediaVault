'use client';

import { signOut, type User } from 'firebase/auth';
import { ApiClientError, clearMediaUrlCache, isLikelyNetworkError } from './api-client';
import { getFirebaseClientAuth, isFirebaseConfigured } from './firebase-client';
import {
  bumpWipeEpoch,
  getWipeEpoch,
  idbGet,
  STORE_SESSIONS,
  wipeAllOfflineData,
  withGuardedWrite,
  type OfflineSessionRecord,
} from './offline-db';

export const OFFLINE_SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000; // 7 days
export const CLOCK_ROLLBACK_TOLERANCE_MS = 5 * 60 * 1000; // 5 minutes
const BROADCAST_CHANNEL_NAME = 'mediavault-offline-sync';

export type OfflineBroadcastMessage =
  | { type: 'LOCK_AND_WIPE'; reason?: string }
  | { type: 'MEDIA_OFFLINE_UPDATED'; userId: string }
  | { type: 'PASSWORD_OFFLINE_UPDATED'; userId: string }
  | { type: 'SESSION_VERIFIED'; userId: string; ok: boolean };

const HARD_REVOKED_FIREBASE_CODES = new Set([
  'auth/user-disabled',
  'auth/user-token-expired',
  'auth/invalid-user-token',
  'auth/user-not-found',
  'auth/id-token-revoked',
  'auth/requires-recent-login',
  'auth/token-expired',
]);

export type AuthFailureClass = 'hard_auth_rejected' | 'network_offline' | 'other_error';

/**
 * Strictly distinguishes hard account revocations/bans/admin denials from genuine
 * offline network failures so a banned or revoked user can NEVER fall back to offline mode.
 */
export function classifyAuthFailure(err: unknown): AuthFailureClass {
  if (err instanceof ApiClientError) {
    if (err.status === 401 || err.status === 403) {
      return 'hard_auth_rejected';
    }
    return 'other_error';
  }

  if (typeof err === 'object' && err !== null && 'code' in err) {
    const code = String((err as { code?: unknown }).code);
    if (HARD_REVOKED_FIREBASE_CODES.has(code)) {
      return 'hard_auth_rejected';
    }
    if (code === 'auth/network-request-failed') {
      return 'network_offline';
    }
  }

  if (isLikelyNetworkError(err)) {
    return 'network_offline';
  }

  if (typeof navigator !== 'undefined' && navigator.onLine === false) {
    return 'network_offline';
  }

  return 'other_error';
}

export function isOfflineSessionRecordValid(
  record: OfflineSessionRecord | null,
  expectedUid: string,
  nowMs = Date.now()
): boolean {
  if (!record || record.uid !== expectedUid) return false;
  if (!Number.isFinite(record.verifiedAt) || !Number.isFinite(record.expiresAt)) return false;
  // Guard against forward expiry AND device clock rollback defeating the 7-day cap
  if (nowMs >= record.expiresAt) return false;
  if (nowMs + CLOCK_ROLLBACK_TOLERANCE_MS < record.verifiedAt) return false;
  return true;
}

export async function recordOfflineSession(params: {
  uid: string;
  email: string | null;
  serverTimeMs?: number | null;
}): Promise<void> {
  const epoch = getWipeEpoch();
  const baseNow =
    typeof params.serverTimeMs === 'number' && Number.isFinite(params.serverTimeMs)
      ? params.serverTimeMs
      : Date.now();
  const record: OfflineSessionRecord = {
    uid: params.uid,
    email: params.email,
    verifiedAt: baseNow,
    expiresAt: baseNow + OFFLINE_SESSION_TTL_MS,
  };
  await withGuardedWrite([STORE_SESSIONS], epoch, async (tx) => {
    tx.objectStore(STORE_SESSIONS).put(record);
  });
}

/**
 * Verifies whether a Firebase user restored locally may enter Offline Vault Mode:
 *  1. Rejects immediately if the cached ID token carries `admin === true`.
 *  2. Requires an unexpired, clock-valid `offline_sessions` record written after
 *     an earlier server-confirmed `200 OK` from `/api/user/verify`.
 */
export async function canEnterOfflineSession(user: User): Promise<boolean> {
  try {
    const tokenResult = await user.getIdTokenResult(false);
    if (tokenResult.claims?.admin === true) {
      return false;
    }
  } catch {
    // If cached token cannot even be inspected locally, fail closed
    return false;
  }

  const record = await idbGet<OfflineSessionRecord>(STORE_SESSIONS, user.uid);
  return isOfflineSessionRecordValid(record, user.uid, Date.now());
}

// Local listeners + BroadcastChannel for instant cross-tab lock & wipe
type BroadcastListener = (msg: OfflineBroadcastMessage) => void;
const localListeners = new Set<BroadcastListener>();
let sharedChannel: BroadcastChannel | null = null;

function ensureChannel(): BroadcastChannel | null {
  if (typeof BroadcastChannel === 'undefined') return null;
  if (sharedChannel) return sharedChannel;
  try {
    sharedChannel = new BroadcastChannel(BROADCAST_CHANNEL_NAME);
    sharedChannel.onmessage = (ev: MessageEvent<OfflineBroadcastMessage>) => {
      const msg = ev.data;
      if (!msg || typeof msg !== 'object' || typeof msg.type !== 'string') return;
      if (msg.type === 'LOCK_AND_WIPE') {
        clearMediaUrlCache();
        bumpWipeEpoch();
      }
      for (const listener of localListeners) {
        try {
          listener(msg);
        } catch {
          // Never let one subscriber break broadcast delivery
        }
      }
    };
  } catch {
    sharedChannel = null;
  }
  return sharedChannel;
}

export function subscribeOfflineBroadcast(listener: BroadcastListener): () => void {
  ensureChannel();
  localListeners.add(listener);
  return () => {
    localListeners.delete(listener);
  };
}

export function publishOfflineBroadcast(msg: OfflineBroadcastMessage): void {
  const ch = ensureChannel();
  if (ch) {
    try {
      ch.postMessage(msg);
    } catch {
      // Ignore closed channel errors
    }
  }
  // Also notify same-tab subscribers immediately (BroadcastChannel only delivers to other contexts)
  for (const listener of localListeners) {
    try {
      listener(msg);
    } catch {
      // Ignore listener errors
    }
  }
}

/**
 * Single authoritative sign-out & wipe routine used across VaultDashboard, HomePage,
 * AdminPortalPage, and revocation handlers.
 *
 * Guarantees:
 * 1. Synchronous local + cross-tab Password Vault lock & clipboard clear via BroadcastChannel.
 * 2. Monotonic `wipeEpoch` bump + AbortController cancel so in-flight writes cannot resurrect data.
 * 3. Unconditional wipe of ALL IndexedDB offline stores + in-memory signed URL cache.
 * 4. Firebase `signOut()`.
 */
export async function signOutAndWipeAll(reason?: string): Promise<void> {
  clearMediaUrlCache();
  publishOfflineBroadcast({ type: 'LOCK_AND_WIPE', reason });
  await wipeAllOfflineData();
  if (isFirebaseConfigured()) {
    try {
      const auth = getFirebaseClientAuth();
      await signOut(auth);
    } catch {
      // Even if Firebase signOut fails offline, local caches & session state are wiped
    }
  }
}
