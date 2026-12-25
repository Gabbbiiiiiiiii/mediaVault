'use client';

import { useEffect, useState } from 'react';
import type { User } from 'firebase/auth';
import {
  Archive,
  ArchiveRestore,
  CheckCircle2,
  ChevronLeft,
  ChevronRight,
  CloudOff,
  Download,
  FileText,
  Pin,
  PinOff,
  RefreshCw,
  RotateCcw,
  Trash2,
  X,
} from 'lucide-react';
import {
  getMediaAccessUrl,
  isLikelyNetworkError,
  peekCachedMediaAccessUrl,
  prefetchMediaAccessUrl,
} from '@/lib/api-client';
import { formatBytes, formatDuration } from '@/lib/client-media';
import { isSafeInlineMime } from '@/lib/magic-bytes';
import type { PublicMediaItem } from '@/lib/media-handlers';
import type { OfflineQueuedUploadRecord, SavedMediaFileRecord } from '@/lib/offline-db';
import {
  getCachedThumbnailBlob,
  getSavedMediaFile,
  removeSavedMediaFile,
  saveMediaFileOffline,
  triggerSafeOfflineDownload,
} from '@/lib/offline-media';
import { useBlobObjectUrl } from '@/lib/use-blob-url';
import type { MediaAction } from '@/lib/validation';

interface MediaPreviewModalProps {
  user: User;
  isOnline: boolean;
  item?: PublicMediaItem | null;
  queuedItem?: OfflineQueuedUploadRecord | null;
  prevItem?: PublicMediaItem | null;
  nextItem?: PublicMediaItem | null;
  onNavigate?: (item: PublicMediaItem) => void;
  onClose: () => void;
  onAction: (id: string, action: MediaAction) => Promise<void>;
  onSavedOfflineChange?: () => void;
  onRemoveQueued?: (localId: string) => Promise<void>;
  onRetryQueued?: () => Promise<void>;
}

export function MediaPreviewModal({
  user,
  isOnline,
  item = null,
  queuedItem = null,
  prevItem = null,
  nextItem = null,
  onNavigate,
  onClose,
  onAction,
  onSavedOfflineChange,
  onRemoveQueued,
  onRetryQueued,
}: MediaPreviewModalProps) {
  const [initialCached] = useState(() =>
    item ? peekCachedMediaAccessUrl(user, item.id, false) : null
  );
  const [signedUrl, setSignedUrl] = useState<string | null>(initialCached?.url ?? null);
  const [disposition, setDisposition] = useState<'inline' | 'attachment'>(
    initialCached?.disposition ?? 'attachment'
  );
  const [loading, setLoading] = useState(Boolean(item && !initialCached && isOnline));
  const [fullImageLoaded, setFullImageLoaded] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [savingOffline, setSavingOffline] = useState(false);
  const [savedRecord, setSavedRecord] = useState<SavedMediaFileRecord | null>(null);
  const [cachedThumbBlob, setCachedThumbBlob] = useState<Blob | null>(null);
  const [offlineFallbackUsed, setOfflineFallbackUsed] = useState(false);

  const localBlob = queuedItem?.fileBlob ?? savedRecord?.blob ?? null;
  const localBlobUrl = useBlobObjectUrl(localBlob);
  const cachedThumbUrl = useBlobObjectUrl(queuedItem?.thumbBlob ?? cachedThumbBlob);

  // Load saved-offline record & cached thumbnail for cloud items
  useEffect(() => {
    if (!item) return;
    let active = true;
    Promise.all([
      getSavedMediaFile(user.uid, item.id),
      getCachedThumbnailBlob(user.uid, item.id),
    ])
      .then(([saved, thumb]) => {
        if (!active) return;
        setSavedRecord(saved);
        setCachedThumbBlob(thumb);
      })
      .catch(() => undefined);

    return () => {
      active = false;
    };
  }, [user.uid, item]);

  // Fetch signed R2 URL when online and viewing a cloud item
  useEffect(() => {
    if (!item || !isOnline) return;
    let active = true;

    if (!initialCached) {
      getMediaAccessUrl(user, item.id, false)
        .then((res) => {
          if (!active) return;
          setSignedUrl(res.url);
          setDisposition(res.disposition);
          setOfflineFallbackUsed(false);
          setError(null);
        })
        .catch((err) => {
          if (!active) return;
          if (isLikelyNetworkError(err)) {
            setOfflineFallbackUsed(true);
            setError(null);
          } else {
            setError(err instanceof Error ? err.message : 'Failed to load media');
          }
        })
        .finally(() => {
          if (active) setLoading(false);
        });
    }

    if (nextItem) prefetchMediaAccessUrl(user, nextItem);
    if (prevItem) prefetchMediaAccessUrl(user, prevItem);

    return () => {
      active = false;
    };
  }, [user, item, isOnline, initialCached, prevItem, nextItem]);

  // Keyboard navigation
  useEffect(() => {
    function onKeyDown(e: KeyboardEvent) {
      if (e.key === 'Escape') {
        onClose();
      } else if (item && e.key === 'ArrowRight' && nextItem && onNavigate) {
        e.preventDefault();
        onNavigate(nextItem);
      } else if (item && e.key === 'ArrowLeft' && prevItem && onNavigate) {
        e.preventDefault();
        onNavigate(prevItem);
      }
    }
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [item, prevItem, nextItem, onNavigate, onClose]);

  const activeName = queuedItem?.originalName ?? item?.originalName ?? '';
  const activeMime = queuedItem?.mimeType ?? item?.mimeType ?? 'application/octet-stream';
  const activeSize = queuedItem?.fileSize ?? item?.fileSize ?? 0;
  const activeWidth = queuedItem?.width ?? item?.width ?? null;
  const activeHeight = queuedItem?.height ?? item?.height ?? null;
  const activeDuration = formatDuration(queuedItem?.durationMs ?? item?.durationMs);
  const activeCategory = queuedItem?.category ?? item?.category ?? 'file';
  const inlineAllowed = isSafeInlineMime(activeMime);
  const thumbPreviewSrc = item?.thumbnailUrl ?? cachedThumbUrl;

  const effectiveOfflineFallback = !isOnline || offlineFallbackUsed;
  const effectiveLoading = loading && isOnline && !offlineFallbackUsed;

  // Prefer local verified blob when queued OR when pinned offline (instant zero-network playback!)
  const mediaSrc =
    queuedItem && localBlobUrl
      ? localBlobUrl
      : savedRecord && localBlobUrl
        ? localBlobUrl
        : !effectiveOfflineFallback && signedUrl && disposition === 'inline'
          ? signedUrl
          : null;

  async function handleDownload() {
    if (queuedItem) {
      triggerSafeOfflineDownload(queuedItem.fileBlob, queuedItem.originalName, queuedItem.mimeType);
      return;
    }
    if (savedRecord && (!isOnline || offlineFallbackUsed)) {
      triggerSafeOfflineDownload(savedRecord.blob, savedRecord.item.originalName, savedRecord.item.mimeType);
      return;
    }
    if (!item) return;
    if (!isOnline) {
      setError('This file is not saved offline. Connect to the internet to download it.');
      return;
    }
    try {
      if (signedUrl && disposition === 'attachment') {
        window.open(signedUrl, '_blank', 'noopener,noreferrer');
        return;
      }
      const res = await getMediaAccessUrl(user, item.id, true);
      window.open(res.url, '_blank', 'noopener,noreferrer');
    } catch (err) {
      if (savedRecord) {
        triggerSafeOfflineDownload(
          savedRecord.blob,
          savedRecord.item.originalName,
          savedRecord.item.mimeType
        );
        return;
      }
      setError(err instanceof Error ? err.message : 'Download failed');
    }
  }

  async function handleToggleSaveOffline() {
    if (!item || savingOffline) return;
    setError(null);
    setSavingOffline(true);
    try {
      if (savedRecord) {
        await removeSavedMediaFile(user.uid, item.id);
        setSavedRecord(null);
      } else {
        if (!isOnline) {
          setError('Connect to the internet to save this file for offline use.');
          return;
        }
        const saved = await saveMediaFileOffline(user, item);
        setSavedRecord(saved);
      }
      onSavedOfflineChange?.();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not update offline file cache');
    } finally {
      setSavingOffline(false);
    }
  }

  async function triggerAction(action: MediaAction) {
    if (!item || !isOnline) return;
    setBusy(true);
    try {
      await onAction(item.id, action);
      onClose();
    } finally {
      setBusy(false);
    }
  }

  async function handleRemoveQueued() {
    if (!queuedItem || !onRemoveQueued) return;
    setBusy(true);
    try {
      await onRemoveQueued(queuedItem.localId);
      onClose();
    } finally {
      setBusy(false);
    }
  }

  if (!item && !queuedItem) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 p-3 backdrop-blur-sm sm:p-4"
      onClick={onClose}
    >
      <div
        className="flex max-h-[92dvh] w-full max-w-4xl flex-col overflow-hidden rounded-2xl border border-slate-800 bg-slate-950 shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center justify-between gap-3 border-b border-slate-800 px-3.5 py-3 sm:gap-4 sm:px-5 sm:py-3.5">
          <div className="min-w-0">
            <div className="flex items-center gap-2">
              <h2 className="truncate text-sm font-semibold text-white">{activeName}</h2>
              {queuedItem ? (
                <span className="shrink-0 rounded-full border border-amber-400/35 bg-amber-500/15 px-2 py-0.5 text-[10px] font-medium text-amber-200">
                  {queuedItem.syncStatus === 'failed'
                    ? 'Sync failed'
                    : queuedItem.syncStatus === 'syncing'
                      ? 'Syncing…'
                      : 'Queued offline'}
                </span>
              ) : savedRecord ? (
                <span className="inline-flex shrink-0 items-center gap-1 rounded-full border border-emerald-400/30 bg-emerald-500/15 px-2 py-0.5 text-[10px] font-medium text-emerald-200">
                  <CheckCircle2 className="h-3 w-3" />
                  Saved offline
                </span>
              ) : null}
            </div>
            <p className="text-xs text-slate-400">
              {activeMime} · {formatBytes(activeSize)}
              {activeWidth && activeHeight ? ` · ${activeWidth}×${activeHeight}` : ''}
              {activeDuration ? ` · ${activeDuration}` : ''}
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close preview"
            className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-800 hover:text-white"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        <div className="relative flex flex-1 items-center justify-center overflow-auto bg-[#07090d] p-3 sm:p-6">
          {item && prevItem && onNavigate ? (
            <button
              type="button"
              onClick={() => onNavigate(prevItem)}
              aria-label="Previous item"
              className="absolute left-2 top-1/2 z-10 -translate-y-1/2 rounded-full border border-slate-700/80 bg-black/65 p-2 text-slate-200 backdrop-blur-sm transition hover:border-indigo-400/50 hover:bg-black/85 hover:text-white sm:left-3"
            >
              <ChevronLeft className="h-5 w-5" />
            </button>
          ) : null}

          {item && nextItem && onNavigate ? (
            <button
              type="button"
              onClick={() => onNavigate(nextItem)}
              aria-label="Next item"
              className="absolute right-2 top-1/2 z-10 -translate-y-1/2 rounded-full border border-slate-700/80 bg-black/65 p-2 text-slate-200 backdrop-blur-sm transition hover:border-indigo-400/50 hover:bg-black/85 hover:text-white sm:right-3"
            >
              <ChevronRight className="h-5 w-5" />
            </button>
          ) : null}

          {error ? (
            <p className="text-sm text-rose-400">{error}</p>
          ) : activeCategory === 'image' && inlineAllowed ? (
            <div className="relative flex min-h-[240px] w-full flex-col items-center justify-center gap-3">
              {thumbPreviewSrc && (!fullImageLoaded || !mediaSrc) ? (
                /* eslint-disable-next-line @next/next/no-img-element */
                <img
                  src={thumbPreviewSrc}
                  alt={activeName}
                  referrerPolicy="no-referrer"
                  className={`max-h-[62vh] max-w-full rounded-lg object-contain transition ${
                    mediaSrc ? 'opacity-85 blur-[2px]' : 'opacity-90'
                  }`}
                />
              ) : null}

              {mediaSrc ? (
                /* eslint-disable-next-line @next/next/no-img-element */
                <img
                  src={mediaSrc}
                  alt={activeName}
                  decoding="async"
                  fetchPriority="high"
                  referrerPolicy="no-referrer"
                  onLoad={() => setFullImageLoaded(true)}
                  className={`max-h-[65vh] max-w-full rounded-lg object-contain transition-opacity duration-200 ${
                    fullImageLoaded
                      ? 'opacity-100'
                      : thumbPreviewSrc
                        ? 'absolute inset-0 m-auto opacity-0'
                        : 'opacity-100'
                  }`}
                />
              ) : effectiveOfflineFallback && !savedRecord ? (
                <div className="flex items-center gap-2 rounded-xl border border-amber-500/30 bg-amber-500/10 px-3.5 py-2 text-xs text-amber-200">
                  <CloudOff className="h-4 w-4 shrink-0" />
                  <span>Full image not saved offline. Connect to load full resolution.</span>
                </div>
              ) : !thumbPreviewSrc && effectiveLoading ? (
                <p className="text-sm text-slate-400">Loading image…</p>
              ) : null}
            </div>
          ) : activeCategory === 'video' && inlineAllowed ? (
            mediaSrc ? (
              <video
                src={mediaSrc}
                poster={thumbPreviewSrc ?? undefined}
                controls
                playsInline
                preload="auto"
                className="max-h-[65vh] max-w-full rounded-lg bg-black"
              />
            ) : (
              <div className="relative flex min-h-[240px] w-full flex-col items-center justify-center gap-3">
                {thumbPreviewSrc ? (
                  /* eslint-disable-next-line @next/next/no-img-element */
                  <img
                    src={thumbPreviewSrc}
                    alt={activeName}
                    referrerPolicy="no-referrer"
                    className="max-h-[55vh] max-w-full rounded-lg object-contain opacity-70"
                  />
                ) : null}
                <p className="text-xs text-slate-400">
                  {effectiveOfflineFallback && !savedRecord
                    ? 'Video not saved offline. Connect to stream or tap "Save Offline" when online.'
                    : 'Preparing private video stream…'}
                </p>
              </div>
            )
          ) : effectiveLoading && !savedRecord ? (
            <p className="text-sm text-slate-400">Preparing private download link…</p>
          ) : (
            <div className="flex flex-col items-center gap-3 py-10 text-center">
              <div className="flex h-16 w-16 items-center justify-center rounded-2xl bg-slate-900 text-indigo-400 ring-1 ring-slate-800">
                <FileText className="h-8 w-8" />
              </div>
              <p className="text-sm font-medium text-slate-200">{activeName}</p>
              <p className="max-w-sm text-xs text-slate-500">
                {queuedItem
                  ? 'Stored locally in your offline upload queue. Non-media files download safely as attachments.'
                  : savedRecord
                    ? 'Saved offline on this device. Non-media files download safely as attachments.'
                    : effectiveOfflineFallback
                      ? 'File not saved offline. Connect to the internet to download it.'
                      : 'Non-media files are served with forced download headers from an isolated storage origin for security.'}
              </p>
              {(queuedItem || savedRecord || isOnline) ? (
                <button
                  type="button"
                  onClick={() => void handleDownload()}
                  className="mt-2 inline-flex items-center gap-2 rounded-lg bg-indigo-600 px-4 py-2 text-xs font-medium text-white hover:bg-indigo-500"
                >
                  <Download className="h-4 w-4" />
                  Download File
                </button>
              ) : null}
            </div>
          )}
        </div>

        {queuedItem?.lastError ? (
          <div className="border-t border-rose-500/30 bg-rose-500/10 px-5 py-2.5 text-xs text-rose-200">
            Sync error: {queuedItem.lastError}
          </div>
        ) : null}

        <div className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-800 px-3.5 py-3 sm:px-5">
          <div className="flex flex-wrap items-center gap-2">
            {(queuedItem || savedRecord || isOnline) ? (
              <button
                type="button"
                onClick={() => void handleDownload()}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800"
              >
                <Download className="h-3.5 w-3.5" />
                Download
              </button>
            ) : null}

            {item && item.status !== 'deleted' ? (
              <button
                type="button"
                disabled={savingOffline || (!savedRecord && !isOnline)}
                onClick={() => void handleToggleSaveOffline()}
                className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-medium transition disabled:opacity-50 ${
                  savedRecord
                    ? 'border-emerald-500/40 bg-emerald-500/15 text-emerald-200 hover:bg-emerald-500/25'
                    : 'border-indigo-500/40 bg-indigo-500/10 text-indigo-200 hover:bg-indigo-500/20'
                }`}
              >
                {savedRecord ? (
                  <>
                    <PinOff className="h-3.5 w-3.5" />
                    {savingOffline ? 'Removing…' : 'Remove Offline Copy'}
                  </>
                ) : (
                  <>
                    <Pin className="h-3.5 w-3.5" />
                    {savingOffline ? 'Saving Offline…' : 'Save Offline'}
                  </>
                )}
              </button>
            ) : null}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {queuedItem ? (
              <>
                {isOnline && onRetryQueued ? (
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => void onRetryQueued()}
                    className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-indigo-500 disabled:opacity-50"
                  >
                    <RefreshCw className="h-3.5 w-3.5" />
                    Sync Now
                  </button>
                ) : null}
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void handleRemoveQueued()}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-1.5 text-xs font-medium text-rose-200 hover:bg-rose-500/20 disabled:opacity-50"
                >
                  <Trash2 className="h-3.5 w-3.5" />
                  Cancel Upload
                </button>
              </>
            ) : item ? (
              <>
                {item.status === 'active' && (
                  <button
                    type="button"
                    disabled={busy || !isOnline}
                    title={!isOnline ? 'Requires internet connection' : undefined}
                    onClick={() => void triggerAction('archive')}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800 disabled:opacity-40"
                  >
                    <Archive className="h-3.5 w-3.5" />
                    Archive
                  </button>
                )}
                {item.status === 'archived' && (
                  <button
                    type="button"
                    disabled={busy || !isOnline}
                    title={!isOnline ? 'Requires internet connection' : undefined}
                    onClick={() => void triggerAction('unarchive')}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800 disabled:opacity-40"
                  >
                    <ArchiveRestore className="h-3.5 w-3.5" />
                    Move to Library
                  </button>
                )}
                {item.status !== 'deleted' ? (
                  <button
                    type="button"
                    disabled={busy || !isOnline}
                    title={!isOnline ? 'Requires internet connection' : undefined}
                    onClick={() => void triggerAction('trash')}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-1.5 text-xs font-medium text-rose-200 hover:bg-rose-500/20 disabled:opacity-40"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                    Move to Trash
                  </button>
                ) : (
                  <>
                    <button
                      type="button"
                      disabled={busy || !isOnline}
                      title={!isOnline ? 'Requires internet connection' : undefined}
                      onClick={() => void triggerAction('restore')}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-3 py-1.5 text-xs font-medium text-emerald-200 hover:bg-emerald-500/20 disabled:opacity-40"
                    >
                      <RotateCcw className="h-3.5 w-3.5" />
                      Restore
                    </button>
                    <button
                      type="button"
                      disabled={busy || !isOnline}
                      title={!isOnline ? 'Requires internet connection' : undefined}
                      onClick={() => void triggerAction('permanent_delete')}
                      className="inline-flex items-center gap-1.5 rounded-lg bg-rose-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-rose-500 disabled:opacity-40"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                      Delete Permanently
                    </button>
                  </>
                )}
              </>
            ) : null}
          </div>
        </div>
      </div>
    </div>
  );
}
