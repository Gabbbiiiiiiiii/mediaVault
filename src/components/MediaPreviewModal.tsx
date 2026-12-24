'use client';

import { useEffect, useState } from 'react';
import type { User } from 'firebase/auth';
import {
  Archive,
  ArchiveRestore,
  ChevronLeft,
  ChevronRight,
  Download,
  FileText,
  RotateCcw,
  Trash2,
  X,
} from 'lucide-react';
import {
  getMediaAccessUrl,
  peekCachedMediaAccessUrl,
  prefetchMediaAccessUrl,
} from '@/lib/api-client';
import { formatBytes, formatDuration } from '@/lib/client-media';
import type { PublicMediaItem } from '@/lib/media-handlers';
import type { MediaAction } from '@/lib/validation';

interface MediaPreviewModalProps {
  user: User;
  item: PublicMediaItem;
  prevItem?: PublicMediaItem | null;
  nextItem?: PublicMediaItem | null;
  onNavigate?: (item: PublicMediaItem) => void;
  onClose: () => void;
  onAction: (id: string, action: MediaAction) => Promise<void>;
}

export function MediaPreviewModal({
  user,
  item,
  prevItem = null,
  nextItem = null,
  onNavigate,
  onClose,
  onAction,
}: MediaPreviewModalProps) {
  // Capture initial cache hit once per mounted modal (keyed by item.id) so useEffect runs once
  const [initialCached] = useState(() => peekCachedMediaAccessUrl(user, item.id, false));
  const [signedUrl, setSignedUrl] = useState<string | null>(initialCached?.url ?? null);
  const [disposition, setDisposition] = useState<'inline' | 'attachment'>(
    initialCached?.disposition ?? 'attachment'
  );
  const [loading, setLoading] = useState(!initialCached);
  const [fullImageLoaded, setFullImageLoaded] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    let active = true;

    if (!initialCached) {
      getMediaAccessUrl(user, item.id, false)
        .then((res) => {
          if (!active) return;
          setSignedUrl(res.url);
          setDisposition(res.disposition);
          setError(null);
        })
        .catch((err) => {
          if (!active) return;
          setError(err instanceof Error ? err.message : 'Failed to load media');
        })
        .finally(() => {
          if (active) setLoading(false);
        });
    }

    // Warm adjacent gallery items so Next/Prev arrows feel instant
    if (nextItem) prefetchMediaAccessUrl(user, nextItem);
    if (prevItem) prefetchMediaAccessUrl(user, prevItem);

    function onKeyDown(e: KeyboardEvent) {
      if (e.key === 'Escape') {
        onClose();
      } else if (e.key === 'ArrowRight' && nextItem && onNavigate) {
        e.preventDefault();
        onNavigate(nextItem);
      } else if (e.key === 'ArrowLeft' && prevItem && onNavigate) {
        e.preventDefault();
        onNavigate(prevItem);
      }
    }
    window.addEventListener('keydown', onKeyDown);
    return () => {
      active = false;
      window.removeEventListener('keydown', onKeyDown);
    };
  }, [user, item.id, initialCached, prevItem, nextItem, onNavigate, onClose]);

  async function handleDownload() {
    try {
      // Non-media files already carry Content-Disposition: attachment on their cached URL
      if (signedUrl && disposition === 'attachment') {
        window.open(signedUrl, '_blank', 'noopener,noreferrer');
        return;
      }
      const res = await getMediaAccessUrl(user, item.id, true);
      window.open(res.url, '_blank', 'noopener,noreferrer');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Download failed');
    }
  }

  async function triggerAction(action: MediaAction) {
    setBusy(true);
    try {
      await onAction(item.id, action);
      onClose();
    } finally {
      setBusy(false);
    }
  }

  const durationLabel = formatDuration(item.durationMs);

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 p-4 backdrop-blur-sm"
      onClick={onClose}
    >
      <div
        className="flex max-h-[90vh] w-full max-w-4xl flex-col overflow-hidden rounded-2xl border border-slate-800 bg-slate-950 shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center justify-between gap-4 border-b border-slate-800 px-5 py-3.5">
          <div className="min-w-0">
            <h2 className="truncate text-sm font-semibold text-white">{item.originalName}</h2>
            <p className="text-xs text-slate-400">
              {item.mimeType} · {formatBytes(item.fileSize)}
              {item.width && item.height ? ` · ${item.width}×${item.height}` : ''}
              {durationLabel ? ` · ${durationLabel}` : ''}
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

        <div className="relative flex flex-1 items-center justify-center overflow-auto bg-[#07090d] p-6">
          {prevItem && onNavigate ? (
            <button
              type="button"
              onClick={() => onNavigate(prevItem)}
              aria-label="Previous item"
              className="absolute left-3 top-1/2 z-10 -translate-y-1/2 rounded-full border border-slate-700/80 bg-black/65 p-2 text-slate-200 backdrop-blur-sm transition hover:border-indigo-400/50 hover:bg-black/85 hover:text-white"
            >
              <ChevronLeft className="h-5 w-5" />
            </button>
          ) : null}

          {nextItem && onNavigate ? (
            <button
              type="button"
              onClick={() => onNavigate(nextItem)}
              aria-label="Next item"
              className="absolute right-3 top-1/2 z-10 -translate-y-1/2 rounded-full border border-slate-700/80 bg-black/65 p-2 text-slate-200 backdrop-blur-sm transition hover:border-indigo-400/50 hover:bg-black/85 hover:text-white"
            >
              <ChevronRight className="h-5 w-5" />
            </button>
          ) : null}

          {error ? (
            <p className="text-sm text-rose-400">{error}</p>
          ) : item.category === 'image' ? (
            <div className="relative flex min-h-[240px] w-full items-center justify-center">
              {/* Instant cached thumbnail placeholder while full-res image fetches & decodes */}
              {item.thumbnailUrl && !fullImageLoaded ? (
                /* eslint-disable-next-line @next/next/no-img-element */
                <img
                  src={item.thumbnailUrl}
                  alt={item.originalName}
                  referrerPolicy="no-referrer"
                  className="max-h-[65vh] max-w-full rounded-lg object-contain opacity-85 blur-[2px] transition"
                />
              ) : null}

              {signedUrl && disposition === 'inline' ? (
                /* eslint-disable-next-line @next/next/no-img-element */
                <img
                  src={signedUrl}
                  alt={item.originalName}
                  decoding="async"
                  fetchPriority="high"
                  referrerPolicy="no-referrer"
                  onLoad={() => setFullImageLoaded(true)}
                  className={`max-h-[65vh] max-w-full rounded-lg object-contain transition-opacity duration-200 ${
                    fullImageLoaded
                      ? 'opacity-100'
                      : item.thumbnailUrl
                        ? 'absolute inset-0 m-auto opacity-0'
                        : 'opacity-100'
                  }`}
                />
              ) : !item.thumbnailUrl && loading ? (
                <p className="text-sm text-slate-400">Loading image…</p>
              ) : null}
            </div>
          ) : item.category === 'video' ? (
            signedUrl && disposition === 'inline' ? (
              <video
                src={signedUrl}
                poster={item.thumbnailUrl ?? undefined}
                controls
                playsInline
                preload="auto"
                className="max-h-[65vh] max-w-full rounded-lg bg-black"
              />
            ) : (
              <div className="relative flex min-h-[240px] w-full flex-col items-center justify-center gap-3">
                {item.thumbnailUrl ? (
                  /* eslint-disable-next-line @next/next/no-img-element */
                  <img
                    src={item.thumbnailUrl}
                    alt={item.originalName}
                    referrerPolicy="no-referrer"
                    className="max-h-[55vh] max-w-full rounded-lg object-contain opacity-70"
                  />
                ) : null}
                <p className="text-xs text-slate-400">Preparing private video stream…</p>
              </div>
            )
          ) : loading ? (
            <p className="text-sm text-slate-400">Preparing private download link…</p>
          ) : (
            <div className="flex flex-col items-center gap-3 py-12 text-center">
              <div className="flex h-16 w-16 items-center justify-center rounded-2xl bg-slate-900 text-indigo-400 ring-1 ring-slate-800">
                <FileText className="h-8 w-8" />
              </div>
              <p className="text-sm font-medium text-slate-200">{item.originalName}</p>
              <p className="max-w-sm text-xs text-slate-500">
                Non-media files are served with forced download headers from an isolated storage
                origin for security.
              </p>
              <button
                type="button"
                onClick={handleDownload}
                className="mt-2 inline-flex items-center gap-2 rounded-lg bg-indigo-600 px-4 py-2 text-xs font-medium text-white hover:bg-indigo-500"
              >
                <Download className="h-4 w-4" />
                Download File
              </button>
            </div>
          )}
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-800 px-5 py-3">
          <button
            type="button"
            onClick={handleDownload}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800"
          >
            <Download className="h-3.5 w-3.5" />
            Download
          </button>

          <div className="flex items-center gap-2">
            {item.status === 'active' && (
              <button
                type="button"
                disabled={busy}
                onClick={() => triggerAction('archive')}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800 disabled:opacity-50"
              >
                <Archive className="h-3.5 w-3.5" />
                Archive
              </button>
            )}
            {item.status === 'archived' && (
              <button
                type="button"
                disabled={busy}
                onClick={() => triggerAction('unarchive')}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800 disabled:opacity-50"
              >
                <ArchiveRestore className="h-3.5 w-3.5" />
                Move to Library
              </button>
            )}
            {item.status !== 'deleted' ? (
              <button
                type="button"
                disabled={busy}
                onClick={() => triggerAction('trash')}
                className="inline-flex items-center gap-1.5 rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-1.5 text-xs font-medium text-rose-200 hover:bg-rose-500/20 disabled:opacity-50"
              >
                <Trash2 className="h-3.5 w-3.5" />
                Move to Trash
              </button>
            ) : (
              <>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => triggerAction('restore')}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-3 py-1.5 text-xs font-medium text-emerald-200 hover:bg-emerald-500/20 disabled:opacity-50"
                >
                  <RotateCcw className="h-3.5 w-3.5" />
                  Restore
                </button>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => triggerAction('permanent_delete')}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-rose-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-rose-500 disabled:opacity-50"
                >
                  <Trash2 className="h-3.5 w-3.5" />
                  Delete Permanently
                </button>
              </>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
