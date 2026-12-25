'use client';

import { AlertTriangle, CheckCircle2, CloudOff, RefreshCw } from 'lucide-react';
import type { SyncStatusSnapshot } from '@/lib/offline-sync';

interface OfflineStatusBarProps {
  isOnline: boolean;
  isOfflineSession: boolean;
  syncStatus: SyncStatusSnapshot;
  onSyncNow: () => void;
}

export function OfflineStatusBar({
  isOnline,
  isOfflineSession,
  syncStatus,
  onSyncNow,
}: OfflineStatusBarProps) {
  const totalPending = syncStatus.pendingMediaCount + syncStatus.pendingPasswordCount;
  const totalAttention =
    syncStatus.failedMediaCount +
    syncStatus.failedPasswordCount +
    syncStatus.conflictPasswordCount;

  const isOffline = !isOnline || isOfflineSession;

  if (!isOffline && !syncStatus.syncing && totalPending === 0 && totalAttention === 0) {
    return null;
  }

  const parts: string[] = [];
  if (syncStatus.pendingMediaCount > 0) {
    parts.push(
      `${syncStatus.pendingMediaCount} queued ${
        syncStatus.pendingMediaCount === 1 ? 'upload' : 'uploads'
      }`
    );
  }
  if (syncStatus.pendingPasswordCount > 0) {
    parts.push(
      `${syncStatus.pendingPasswordCount} password ${
        syncStatus.pendingPasswordCount === 1 ? 'change' : 'changes'
      }`
    );
  }
  if (totalAttention > 0) {
    parts.push(`${totalAttention} ${totalAttention === 1 ? 'item needs' : 'items need'} attention`);
  }

  const summary = parts.join(' · ');

  const toneClass = isOffline
    ? 'border-amber-500/35 bg-amber-500/10 text-amber-100'
    : totalAttention > 0
      ? 'border-rose-500/35 bg-rose-500/10 text-rose-100'
      : syncStatus.syncing
        ? 'border-indigo-500/35 bg-indigo-500/10 text-indigo-100'
        : 'border-emerald-500/35 bg-emerald-500/10 text-emerald-100';

  return (
    <div
      role="status"
      className={`flex flex-wrap items-center justify-between gap-2.5 rounded-xl border px-3.5 py-2.5 text-xs ${toneClass}`}
    >
      <div className="flex min-w-0 items-center gap-2">
        {isOffline ? (
          <CloudOff className="h-4 w-4 shrink-0 text-amber-300" />
        ) : totalAttention > 0 ? (
          <AlertTriangle className="h-4 w-4 shrink-0 text-rose-300" />
        ) : syncStatus.syncing ? (
          <RefreshCw className="h-4 w-4 shrink-0 animate-spin text-indigo-300" />
        ) : (
          <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-300" />
        )}
        <div className="min-w-0">
          <span className="font-semibold">
            {isOffline
              ? 'Offline Mode'
              : syncStatus.syncing
                ? 'Syncing offline changes…'
                : totalAttention > 0
                  ? 'Sync needs attention'
                  : 'Pending offline changes ready to sync'}
          </span>
          {summary ? <span className="ml-2 opacity-85">({summary})</span> : null}
          {isOffline && !summary ? (
            <span className="ml-2 opacity-80">
              Uploads, pinned files, and unlocked E2EE passwords work locally and auto-sync when online.
            </span>
          ) : null}
        </div>
      </div>

      {isOnline ? (
        <button
          type="button"
          disabled={syncStatus.syncing}
          onClick={onSyncNow}
          className="inline-flex shrink-0 items-center gap-1.5 rounded-lg border border-white/15 bg-white/10 px-2.5 py-1 text-[11px] font-semibold text-white transition hover:bg-white/20 disabled:opacity-50"
        >
          <RefreshCw className={`h-3 w-3 ${syncStatus.syncing ? 'animate-spin' : ''}`} />
          {syncStatus.syncing ? 'Syncing…' : 'Sync Now'}
        </button>
      ) : null}
    </div>
  );
}
