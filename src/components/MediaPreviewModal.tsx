'use client';

import { useEffect, useState } from 'react';
import type { User } from 'firebase/auth';
import {
  Archive,
  ArchiveRestore,
  Download,
  FileText,
  RotateCcw,
  Trash2,
  X,
} from 'lucide-react';
import { getMediaAccessUrl } from '@/lib/api-client';
import { formatBytes } from '@/lib/client-media';
import type { PublicMediaItem } from '@/lib/media-handlers';
import type { MediaAction } from '@/lib/validation';

interface MediaPreviewModalProps {
  user: User;
  item: PublicMediaItem;
  onClose: () => void;
  onAction: (id: string, action: MediaAction) => Promise<void>;
}

export function MediaPreviewModal({
  user,
  item,
  onClose,
  onAction,
}: MediaPreviewModalProps) {
  const [signedUrl, setSignedUrl] = useState<string | null>(null);
  const [disposition, setDisposition] = useState<'inline' | 'attachment'>('attachment');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    let active = true;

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

    function onKeyDown(e: KeyboardEvent) {
      if (e.key === 'Escape') onClose();
    }
    window.addEventListener('keydown', onKeyDown);
    return () => {
      active = false;
      window.removeEventListener('keydown', onKeyDown);
    };
  }, [user, item.id, onClose]);

  async function handleDownload() {
    try {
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

        <div className="flex flex-1 items-center justify-center overflow-auto bg-[#07090d] p-6">
          {loading ? (
            <p className="text-sm text-slate-400">Generating private signed URL…</p>
          ) : error ? (
            <p className="text-sm text-rose-400">{error}</p>
          ) : signedUrl && disposition === 'inline' && item.category === 'image' ? (
            /* eslint-disable-next-line @next/next/no-img-element */
            <img
              src={signedUrl}
              alt={item.originalName}
              className="max-h-[65vh] max-w-full rounded-lg object-contain"
              referrerPolicy="no-referrer"
            />
          ) : signedUrl && disposition === 'inline' && item.category === 'video' ? (
            <video
              src={signedUrl}
              controls
              preload="metadata"
              className="max-h-[65vh] max-w-full rounded-lg bg-black"
            />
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
