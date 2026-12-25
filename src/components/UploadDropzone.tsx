'use client';

import { useEffect, useRef, useState } from 'react';
import type { User } from 'firebase/auth';
import { CheckCircle2, CloudOff, CloudUpload, XCircle } from 'lucide-react';
import {
  completeUpload,
  isLikelyNetworkError,
  requestUploadUrl,
  uploadDirectToR2,
} from '@/lib/api-client';
import { formatBytes, prepareFileForUpload } from '@/lib/client-media';
import { classifyMime, verifyFileMagicBytes } from '@/lib/magic-bytes';
import type { PublicMediaItem } from '@/lib/media-handlers';
import type { OfflineQueuedUploadRecord } from '@/lib/offline-db';
import {
  cacheMediaItems,
  cacheThumbnailBlobDirectly,
  queueOfflineMediaUpload,
} from '@/lib/offline-media';
import { classifyAuthFailure, signOutAndWipeAll } from '@/lib/offline-session';
import {
  OFFLINE_MAX_FILE_BYTES,
  validateFileBeforePrepare,
} from '@/lib/offline-upload-validator';
import { DEFAULT_MAX_UPLOAD_BYTES } from '@/lib/validation';

interface UploadTask {
  localId: string;
  name: string;
  size: number;
  stage:
    | 'queued'
    | 'validating'
    | 'preparing'
    | 'uploading'
    | 'verifying'
    | 'queued_offline'
    | 'done'
    | 'error';
  progress: number;
  error?: string;
}

interface UploadDropzoneProps {
  user: User;
  isOnline: boolean;
  onItemUploaded?: (item: PublicMediaItem) => void;
  onOfflineItemQueued?: (record: OfflineQueuedUploadRecord) => void;
  onUploadComplete: () => void;
}

const UPLOAD_CONCURRENCY = 3;

function createUploadUuid(): string {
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

export function UploadDropzone({
  user,
  isOnline,
  onItemUploaded,
  onOfflineItemQueued,
  onUploadComplete,
}: UploadDropzoneProps) {
  const inputRef = useRef<HTMLInputElement | null>(null);
  const mountedRef = useRef(true);
  const [dragging, setDragging] = useState(false);
  const [tasks, setTasks] = useState<UploadTask[]>([]);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  function updateTask(localId: string, patch: Partial<UploadTask>) {
    if (!mountedRef.current) return;
    setTasks((prev) => prev.map((t) => (t.localId === localId ? { ...t, ...patch } : t)));
  }

  async function uploadSingleFile(rawFile: File, task: UploadTask): Promise<boolean> {
    const currentlyOnline = isOnline && (typeof navigator === 'undefined' || navigator.onLine);
    const maxAllowedBytes = currentlyOnline ? DEFAULT_MAX_UPLOAD_BYTES : OFFLINE_MAX_FILE_BYTES;

    try {
      // 1. Validate MIME, size, filename, and leading 4 KB magic bytes BEFORE decoding image/video
      updateTask(task.localId, { stage: 'validating', progress: 3 });
      const preCheck = await validateFileBeforePrepare(rawFile, maxAllowedBytes);
      if (!preCheck.ok) {
        updateTask(task.localId, { stage: 'error', error: preCheck.reason });
        return false;
      }

      // 2. Prepare thumbnail + smart image compression (100% local, works offline)
      updateTask(task.localId, { stage: 'preparing', progress: 10 });
      const prepared = await prepareFileForUpload(rawFile, preCheck.resolvedMime);

      // Re-verify magic bytes if client compression changed the image buffer
      const preparedHead = new Uint8Array(await prepared.file.slice(0, 4096).arrayBuffer());
      const postCheck = verifyFileMagicBytes(preparedHead, prepared.mimeType);
      if (!postCheck.valid || !postCheck.verifiedMime) {
        updateTask(task.localId, {
          stage: 'error',
          error: 'Prepared file failed binary verification and was rejected.',
        });
        return false;
      }

      const finalMime = postCheck.verifiedMime;
      const finalCategory = classifyMime(finalMime) ?? preCheck.category;
      const serverMediaId = createUploadUuid();

      updateTask(task.localId, {
        size: prepared.file.size,
        progress: 16,
      });

      const queueForOfflineSync = async () => {
        const queued = await queueOfflineMediaUpload({
          userId: user.uid,
          originalName: preCheck.safeName,
          mimeType: finalMime,
          category: finalCategory,
          file: prepared.file,
          width: prepared.width,
          height: prepared.height,
          durationMs: prepared.durationMs,
          thumbBlob: prepared.thumbBlob,
          serverMediaId,
        });
        updateTask(task.localId, { stage: 'queued_offline', progress: 100 });
        if (mountedRef.current) {
          onOfflineItemQueued?.(queued);
        }
        return true;
      };

      // Offline path: persist directly into IndexedDB queue for auto-sync
      if (!currentlyOnline || (typeof navigator !== 'undefined' && !navigator.onLine)) {
        return await queueForOfflineSync();
      }

      // Online direct-to-R2 path (with automatic fallback to offline queue if network drops mid-upload)
      updateTask(task.localId, { stage: 'uploading', progress: 18 });

      try {
        const ticket = await requestUploadUrl(user, {
          mediaId: serverMediaId,
          fileName: preCheck.safeName,
          mimeType: finalMime,
          fileSize: prepared.file.size,
          width: prepared.width,
          height: prepared.height,
          durationMs: prepared.durationMs,
          thumbSize: prepared.thumbBlob?.size,
        });

        let item: PublicMediaItem;
        if (ticket.alreadyCompleted) {
          item = ticket.item;
        } else {
          let uploadedThumb = false;
          const mainUploadPromise = uploadDirectToR2(
            ticket.uploadUrl,
            prepared.file,
            finalMime,
            (pct) => {
              updateTask(task.localId, {
                progress: Math.min(90, Math.round(18 + pct * 0.72)),
              });
            }
          );

          const thumbUploadPromise =
            ticket.thumbUploadUrl && prepared.thumbBlob
              ? uploadDirectToR2(ticket.thumbUploadUrl, prepared.thumbBlob, 'image/webp')
                  .then(() => {
                    uploadedThumb = true;
                  })
                  .catch(() => {
                    uploadedThumb = false;
                  })
              : Promise.resolve();

          await Promise.all([mainUploadPromise, thumbUploadPromise]);

          updateTask(task.localId, { stage: 'verifying', progress: 95 });
          const completed = await completeUpload(user, {
            mediaId: ticket.mediaId,
            uploadedThumb,
          });
          item = completed.item;
        }

        // Seed offline metadata & thumbnail caches immediately for seamless offline transition
        void cacheMediaItems(user.uid, [item]);
        if (prepared.thumbBlob && item.hasThumbnail) {
          void cacheThumbnailBlobDirectly(user.uid, item.id, prepared.thumbBlob);
        }

        updateTask(task.localId, { stage: 'done', progress: 100 });
        if (mountedRef.current) {
          onItemUploaded?.(item);
        }
        return true;
      } catch (networkOrApiErr) {
        if (classifyAuthFailure(networkOrApiErr) === 'hard_auth_rejected') {
          await signOutAndWipeAll('Your session expired or was revoked.');
          return false;
        }
        if (isLikelyNetworkError(networkOrApiErr)) {
          // Network dropped mid-upload -> seamlessly save to offline queue using same idempotent mediaId!
          return await queueForOfflineSync();
        }
        throw networkOrApiErr;
      }
    } catch (err) {
      updateTask(task.localId, {
        stage: 'error',
        error: err instanceof Error ? err.message : 'Upload failed',
      });
      return false;
    }
  }

  async function processFiles(fileList: FileList | File[]) {
    const files = Array.from(fileList);
    if (files.length === 0) return;

    const initial: UploadTask[] = files.map((f, idx) => ({
      localId: `${Date.now()}-${idx}-${Math.random().toString(36).slice(2)}`,
      name: f.name,
      size: f.size,
      stage: idx < UPLOAD_CONCURRENCY ? 'validating' : 'queued',
      progress: idx < UPLOAD_CONCURRENCY ? 3 : 0,
    }));
    setTasks((prev) => [...initial, ...prev].slice(0, 16));

    let cursor = 0;
    let anySucceeded = false;

    const worker = async () => {
      while (cursor < files.length) {
        const index = cursor;
        cursor += 1;
        const ok = await uploadSingleFile(files[index]!, initial[index]!);
        if (ok) anySucceeded = true;
      }
    };

    const workerCount = Math.min(UPLOAD_CONCURRENCY, files.length);
    await Promise.all(Array.from({ length: workerCount }, () => worker()));

    if (anySucceeded && mountedRef.current) {
      onUploadComplete();
    }
  }

  return (
    <div className="space-y-3">
      <div
        onDragOver={(e) => {
          e.preventDefault();
          setDragging(true);
        }}
        onDragLeave={() => setDragging(false)}
        onDrop={(e) => {
          e.preventDefault();
          setDragging(false);
          void processFiles(e.dataTransfer.files);
        }}
        onClick={() => inputRef.current?.click()}
        role="button"
        tabIndex={0}
        onKeyDown={(e) => {
          if (e.key === 'Enter' || e.key === ' ') inputRef.current?.click();
        }}
        className={`flex cursor-pointer flex-col items-center justify-center rounded-xl border border-dashed px-6 py-7 text-center transition ${
          dragging
            ? 'border-indigo-400 bg-indigo-500/10'
            : !isOnline
              ? 'border-amber-500/40 bg-amber-500/[0.06] hover:border-amber-400/60 hover:bg-amber-500/10'
              : 'border-slate-800 bg-slate-900/40 hover:border-slate-700 hover:bg-slate-900/70'
        }`}
      >
        {isOnline ? (
          <CloudUpload className="mb-2 h-7 w-7 text-indigo-400" />
        ) : (
          <CloudOff className="mb-2 h-7 w-7 text-amber-300" />
        )}
        <p className="text-sm font-medium text-slate-200">
          {isOnline
            ? 'Drop images, videos, or files here — or tap to browse'
            : 'Offline Mode — Tap or drop images, videos, or files to save locally'}
        </p>
        <p className="mt-1 text-xs text-slate-500">
          {isOnline
            ? 'Parallel direct R2 uploads · Instant WebP thumbnails · Magic bytes verified server-side'
            : 'Validated & stored privately on your device (up to 200 MB/file) · Auto-syncs when online'}
        </p>
        <input
          ref={inputRef}
          type="file"
          multiple
          className="hidden"
          onChange={(e) => {
            if (e.target.files) {
              void processFiles(e.target.files);
              e.target.value = '';
            }
          }}
        />
      </div>

      {tasks.length > 0 && (
        <div className="space-y-2 rounded-xl border border-slate-800 bg-slate-950/70 p-3">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Recent Uploads</span>
            <button
              type="button"
              onClick={() => setTasks([])}
              className="text-slate-500 hover:text-slate-300"
            >
              Clear
            </button>
          </div>
          {tasks.map((t) => (
            <div key={t.localId} className="space-y-1 text-xs">
              <div className="flex items-center justify-between gap-2">
                <span className="truncate font-medium text-slate-200">{t.name}</span>
                <span className="flex shrink-0 items-center gap-1.5 text-slate-400">
                  <span>{formatBytes(t.size)}</span>
                  {t.stage === 'done' && <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400" />}
                  {t.stage === 'queued_offline' && (
                    <span className="inline-flex items-center gap-1 text-amber-300">
                      <CloudOff className="h-3.5 w-3.5" />
                      Saved offline
                    </span>
                  )}
                  {t.stage === 'error' && <XCircle className="h-3.5 w-3.5 text-rose-400" />}
                  {t.stage !== 'done' && t.stage !== 'queued_offline' && t.stage !== 'error' && (
                    <span className="capitalize text-indigo-400">
                      {t.stage === 'queued' ? 'Queued' : `${t.stage} (${t.progress}%)`}
                    </span>
                  )}
                </span>
              </div>
              {t.stage === 'error' ? (
                <p className="text-[11px] text-rose-400">{t.error}</p>
              ) : (
                <div className="h-1.5 w-full overflow-hidden rounded-full bg-slate-800">
                  <div
                    className={`h-full transition-all ${
                      t.stage === 'done'
                        ? 'bg-emerald-500'
                        : t.stage === 'queued_offline'
                          ? 'bg-amber-400'
                          : 'bg-indigo-500'
                    }`}
                    style={{ width: `${t.progress}%` }}
                  />
                </div>
              )}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
