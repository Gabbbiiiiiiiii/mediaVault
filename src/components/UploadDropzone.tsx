'use client';

import { useEffect, useMemo, useRef, useState } from 'react';
import type { User } from 'firebase/auth';
import {
  AlertTriangle,
  CheckCircle2,
  CloudOff,
  CloudUpload,
  FileText,
  Film,
  HardDrive,
  Image as ImageIcon,
  Loader2,
  PauseCircle,
  X,
  XCircle,
} from 'lucide-react';
import {
  ApiClientError,
  completeUpload,
  isLikelyNetworkError,
  requestUploadUrl,
  uploadDirectToR2,
} from '@/lib/api-client';
import { formatBytes, prepareFileForUpload } from '@/lib/client-media';
import { classifyMime, verifyFileMagicBytes } from '@/lib/magic-bytes';
import type { PublicMediaItem } from '@/lib/media-handlers';
import type { QuotaSummary } from '@/lib/media-repo';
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
import {
  computeUploadCapacity,
  DEFAULT_QUOTA_FALLBACK_BYTES,
  formatEstimatedCount,
  MAX_FILES_PER_BATCH_OFFLINE,
  MAX_FILES_PER_BATCH_ONLINE,
  planUploadBatch,
} from '@/lib/upload-capacity';
import { DEFAULT_MAX_UPLOAD_BYTES } from '@/lib/validation';

type TaskStage =
  | 'queued'
  | 'validating'
  | 'preparing'
  | 'uploading'
  | 'verifying'
  | 'queued_offline'
  | 'done'
  | 'skipped'
  | 'error';

interface UploadTask {
  localId: string;
  name: string;
  size: number;
  stage: TaskStage;
  progress: number;
  error?: string;
}

interface BatchRunState {
  active: boolean;
  totalFiles: number;
  completedFiles: number;
  failedFiles: number;
  skippedFiles: number;
  offlineQueuedFiles: number;
  totalBytes: number;
  uploadedBytes: number;
  currentFileName: string | null;
  currentStage: string;
  rateLimitSecondsLeft: number;
  cancelled: boolean;
}

interface UploadDropzoneProps {
  user: User;
  isOnline: boolean;
  quota: QuotaSummary | null;
  queuedOfflineBytes?: number;
  onItemUploaded?: (item: PublicMediaItem) => void;
  onOfflineItemQueued?: (record: OfflineQueuedUploadRecord) => void;
  onUploadComplete: () => void;
}

const UPLOAD_CONCURRENCY_DESKTOP = 3;
const UPLOAD_CONCURRENCY_MOBILE = 2;
const MAX_VISIBLE_TASK_ROWS = 12;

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

function sleepAbortable(ms: number, signal: AbortSignal): Promise<boolean> {
  return new Promise((resolve) => {
    if (signal.aborted) {
      resolve(false);
      return;
    }
    const timer = window.setTimeout(() => {
      signal.removeEventListener('abort', onAbort);
      resolve(true);
    }, ms);
    const onAbort = () => {
      window.clearTimeout(timer);
      resolve(false);
    };
    signal.addEventListener('abort', onAbort, { once: true });
  });
}

const INITIAL_BATCH_STATE: BatchRunState = {
  active: false,
  totalFiles: 0,
  completedFiles: 0,
  failedFiles: 0,
  skippedFiles: 0,
  offlineQueuedFiles: 0,
  totalBytes: 0,
  uploadedBytes: 0,
  currentFileName: null,
  currentStage: '',
  rateLimitSecondsLeft: 0,
  cancelled: false,
};

export function UploadDropzone({
  user,
  isOnline,
  quota,
  queuedOfflineBytes = 0,
  onItemUploaded,
  onOfflineItemQueued,
  onUploadComplete,
}: UploadDropzoneProps) {
  const inputRef = useRef<HTMLInputElement | null>(null);
  const mountedRef = useRef(true);
  const batchAbortRef = useRef<AbortController | null>(null);
  const runningRemainingBytesRef = useRef<number | null>(null);
  const rateLimitGateRef = useRef<Promise<void> | null>(null);

  const [dragging, setDragging] = useState(false);
  const [tasks, setTasks] = useState<UploadTask[]>([]);
  const [batch, setBatch] = useState<BatchRunState>(INITIAL_BATCH_STATE);
  const [selectionNotice, setSelectionNotice] = useState<{
    tone: 'amber' | 'rose';
    title: string;
    detail: string;
  } | null>(null);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      batchAbortRef.current?.abort();
    };
  }, []);

  const capacity = useMemo(() => {
    const quotaBytes = quota?.quotaBytes ?? DEFAULT_QUOTA_FALLBACK_BYTES;
    const usedBytes = quota?.usedBytes ?? 0;
    return computeUploadCapacity({
      usedBytes,
      quotaBytes,
      queuedOfflineBytes,
    });
  }, [quota, queuedOfflineBytes]);

  const maxBatchLimit = isOnline ? MAX_FILES_PER_BATCH_ONLINE : MAX_FILES_PER_BATCH_OFFLINE;

  function upsertVisibleTask(task: UploadTask) {
    if (!mountedRef.current) return;
    setTasks((prev) => {
      const idx = prev.findIndex((t) => t.localId === task.localId);
      if (idx >= 0) {
        const next = [...prev];
        next[idx] = task;
        return next;
      }
      return [task, ...prev].slice(0, MAX_VISIBLE_TASK_ROWS);
    });
  }

  function updateVisibleTask(localId: string, patch: Partial<UploadTask>) {
    if (!mountedRef.current) return;
    setTasks((prev) => prev.map((t) => (t.localId === localId ? { ...t, ...patch } : t)));
  }

  async function waitForRateLimitPause(seconds: number, signal: AbortSignal): Promise<boolean> {
    if (rateLimitGateRef.current) {
      await rateLimitGateRef.current;
      return !signal.aborted;
    }

    const waitSec = Math.max(3, Math.min(65, Math.ceil(seconds)));
    let release!: () => void;
    rateLimitGateRef.current = new Promise<void>((r) => {
      release = r;
    });

    try {
      for (let left = waitSec; left > 0; left -= 1) {
        if (signal.aborted || !mountedRef.current) return false;
        setBatch((prev) => ({
          ...prev,
          rateLimitSecondsLeft: left,
          currentStage: `Pausing ${left}s for server rate limit…`,
        }));
        const ok = await sleepAbortable(1_000, signal);
        if (!ok) return false;
      }
      if (mountedRef.current) {
        setBatch((prev) => ({ ...prev, rateLimitSecondsLeft: 0 }));
      }
      return !signal.aborted;
    } finally {
      release();
      rateLimitGateRef.current = null;
    }
  }

  async function uploadSingleFile(
    rawFile: File,
    taskId: string,
    signal: AbortSignal
  ): Promise<'done' | 'queued_offline' | 'skipped' | 'error' | 'cancelled'> {
    if (signal.aborted) return 'cancelled';

    const currentlyOnline = isOnline && (typeof navigator === 'undefined' || navigator.onLine);
    const maxAllowedBytes = currentlyOnline ? DEFAULT_MAX_UPLOAD_BYTES : OFFLINE_MAX_FILE_BYTES;

    upsertVisibleTask({
      localId: taskId,
      name: rawFile.name,
      size: rawFile.size,
      stage: 'validating',
      progress: 4,
    });
    setBatch((prev) => ({
      ...prev,
      currentFileName: rawFile.name,
      currentStage: 'Validating file…',
    }));

    try {
      // 1. Pre-decode validation (size, filename, MIME, and first 4 KB magic bytes)
      const preCheck = await validateFileBeforePrepare(rawFile, maxAllowedBytes);
      if (signal.aborted) return 'cancelled';
      if (!preCheck.ok) {
        updateVisibleTask(taskId, { stage: 'error', error: preCheck.reason });
        return 'error';
      }

      // Fast pre-check for non-compressible files (videos / PDFs / archives) before touching disk/network
      if (
        preCheck.category !== 'image' &&
        runningRemainingBytesRef.current !== null &&
        rawFile.size > runningRemainingBytesRef.current
      ) {
        updateVisibleTask(taskId, {
          stage: 'skipped',
          progress: 0,
          error: `Exceeds remaining ${formatBytes(runningRemainingBytesRef.current)} of your ${formatBytes(capacity.quotaBytes)} quota.`,
        });
        return 'skipped';
      }

      // 2. Local prepare (thumbnail + compression for >1.5 MB images, video poster)
      updateVisibleTask(taskId, { stage: 'preparing', progress: 12 });
      setBatch((prev) => ({
        ...prev,
        currentFileName: rawFile.name,
        currentStage: preCheck.category === 'image' ? 'Optimizing photo…' : 'Preparing file…',
      }));

      const prepared = await prepareFileForUpload(rawFile, preCheck.resolvedMime);
      if (signal.aborted) return 'cancelled';

      const preparedHead = new Uint8Array(await prepared.file.slice(0, 4096).arrayBuffer());
      const postCheck = verifyFileMagicBytes(preparedHead, prepared.mimeType);
      if (!postCheck.valid || !postCheck.verifiedMime) {
        updateVisibleTask(taskId, {
          stage: 'error',
          error: 'Prepared file failed binary verification and was rejected.',
        });
        return 'error';
      }

      // Exact post-compression quota check so we never hammer server after hitting 10 GB
      if (
        runningRemainingBytesRef.current !== null &&
        prepared.file.size > runningRemainingBytesRef.current
      ) {
        updateVisibleTask(taskId, {
          size: prepared.file.size,
          stage: 'skipped',
          progress: 0,
          error: `Skipped — exceeds your remaining ${formatBytes(runningRemainingBytesRef.current)} storage limit.`,
        });
        return 'skipped';
      }

      // Optimistically reserve against running remaining bytes for concurrent workers
      let locallyReservedBytes = 0;
      if (runningRemainingBytesRef.current !== null) {
        locallyReservedBytes = prepared.file.size;
        runningRemainingBytesRef.current = Math.max(
          0,
          runningRemainingBytesRef.current - locallyReservedBytes
        );
      }

      const refundLocalReservation = () => {
        if (locallyReservedBytes > 0 && runningRemainingBytesRef.current !== null) {
          runningRemainingBytesRef.current += locallyReservedBytes;
          locallyReservedBytes = 0;
        }
      };

      const finalMime = postCheck.verifiedMime;
      const finalCategory = classifyMime(finalMime) ?? preCheck.category;
      const serverMediaId = createUploadUuid();

      updateVisibleTask(taskId, {
        size: prepared.file.size,
        progress: 18,
      });

      const queueForOfflineSync = async (): Promise<'queued_offline'> => {
        setBatch((prev) => ({
          ...prev,
          currentFileName: rawFile.name,
          currentStage: 'Saving privately on device…',
        }));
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
        updateVisibleTask(taskId, { stage: 'queued_offline', progress: 100 });
        if (mountedRef.current) {
          onOfflineItemQueued?.(queued);
        }
        return 'queued_offline';
      };

      // Offline path
      if (!currentlyOnline || (typeof navigator !== 'undefined' && !navigator.onLine)) {
        try {
          return await queueForOfflineSync();
        } catch (offlineErr) {
          refundLocalReservation();
          throw offlineErr;
        }
      }

      // Online path with automatic 429 rate-limit backoff (up to 2 retries)
      updateVisibleTask(taskId, { stage: 'uploading', progress: 20 });
      setBatch((prev) => ({
        ...prev,
        currentFileName: rawFile.name,
        currentStage: 'Uploading to private vault…',
      }));

      for (let attempt = 0; attempt < 3; attempt += 1) {
        if (signal.aborted) {
          refundLocalReservation();
          return 'cancelled';
        }
        if (rateLimitGateRef.current) {
          await rateLimitGateRef.current;
          if (signal.aborted) {
            refundLocalReservation();
            return 'cancelled';
          }
        }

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
                updateVisibleTask(taskId, {
                  progress: Math.min(90, Math.round(20 + pct * 0.7)),
                });
              },
              signal
            );

            const thumbUploadPromise =
              ticket.thumbUploadUrl && prepared.thumbBlob
                ? uploadDirectToR2(
                    ticket.thumbUploadUrl,
                    prepared.thumbBlob,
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

            await Promise.all([mainUploadPromise, thumbUploadPromise]);
            if (signal.aborted) {
              refundLocalReservation();
              return 'cancelled';
            }

            updateVisibleTask(taskId, { stage: 'verifying', progress: 95 });
            setBatch((prev) => ({
              ...prev,
              currentFileName: rawFile.name,
              currentStage: 'Verifying file integrity…',
            }));
            const completed = await completeUpload(user, {
              mediaId: ticket.mediaId,
              uploadedThumb,
            });
            item = completed.item;
          }

          void cacheMediaItems(user.uid, [item]);
          if (prepared.thumbBlob && item.hasThumbnail) {
            void cacheThumbnailBlobDirectly(user.uid, item.id, prepared.thumbBlob);
          }

          updateVisibleTask(taskId, { stage: 'done', progress: 100 });
          if (mountedRef.current) {
            onItemUploaded?.(item);
          }
          return 'done';
        } catch (apiErr) {
          if (signal.aborted) {
            refundLocalReservation();
            return 'cancelled';
          }
          if (classifyAuthFailure(apiErr) === 'hard_auth_rejected') {
            refundLocalReservation();
            await signOutAndWipeAll('Your session expired or was revoked.');
            return 'error';
          }
          if (apiErr instanceof ApiClientError && apiErr.status === 429 && attempt < 2) {
            const resumed = await waitForRateLimitPause(apiErr.retryAfterSeconds ?? 15, signal);
            if (!resumed) {
              refundLocalReservation();
              return 'cancelled';
            }
            continue;
          }
          if (apiErr instanceof ApiClientError && apiErr.status === 413) {
            // Authoritative server says storage quota is full -> sync local remaining to 0
            runningRemainingBytesRef.current = 0;
            updateVisibleTask(taskId, {
              stage: 'skipped',
              progress: 0,
              error: apiErr.message,
            });
            return 'skipped';
          }
          if (isLikelyNetworkError(apiErr)) {
            return await queueForOfflineSync();
          }
          refundLocalReservation();
          throw apiErr;
        }
      }

      refundLocalReservation();
      updateVisibleTask(taskId, {
        stage: 'error',
        error: 'Upload rate limit exceeded. Please try again in a minute.',
      });
      return 'error';
    } catch (err) {
      updateVisibleTask(taskId, {
        stage: 'error',
        error: err instanceof Error ? err.message : 'Upload failed',
      });
      return 'error';
    }
  }

  function handleCancelBatch() {
    batchAbortRef.current?.abort();
    setBatch((prev) => ({
      ...prev,
      cancelled: true,
      currentStage: 'Cancelling remaining uploads…',
    }));
  }

  async function processFiles(fileList: FileList | File[]) {
    if (batch.active) {
      setSelectionNotice({
        tone: 'amber',
        title: 'An upload batch is already running',
        detail:
          'Wait for the current upload batch to finish (or tap Cancel) before adding another batch.',
      });
      return;
    }

    const rawArray = Array.from(fileList);
    if (rawArray.length === 0) return;

    const currentlyOnline = isOnline && (typeof navigator === 'undefined' || navigator.onLine);
    const knownRemaining = quota ? capacity.remainingBytes : null;
    const plan = planUploadBatch(rawArray, {
      remainingBytes: knownRemaining,
      isOnline: currentlyOnline,
    });

    // Block immediately when storage quota is already 100% full
    if (plan.quotaBlockedAll) {
      setSelectionNotice({
        tone: 'rose',
        title: `${formatBytes(capacity.quotaBytes)} storage limit reached`,
        detail:
          'Your vault is full. Permanently delete items from Trash to free up space before uploading more files.',
      });
      return;
    }

    // Warn clearly when user selected a massive batch (e.g. 6,000 images) or exceeded remaining quota
    if (plan.exceedsBatchCap && plan.exceedsRemainingQuota) {
      setSelectionNotice({
        tone: 'amber',
        title: `Selected ${plan.totalSelectedCount.toLocaleString('en-US')} files (${formatBytes(plan.totalSelectedBytes)}) — capped to ${plan.maxBatchFiles} per batch`,
        detail: `To prevent mobile browser crashes, MediaVault processes up to ${plan.maxBatchFiles} files at a time. You have ${formatBytes(capacity.remainingBytes)} remaining out of ${formatBytes(capacity.quotaBytes)}—any files that exceed your limit will be skipped automatically.`,
      });
    } else if (plan.exceedsBatchCap) {
      setSelectionNotice({
        tone: 'amber',
        title: `Selected ${plan.totalSelectedCount.toLocaleString('en-US')} files — uploading first ${plan.maxBatchFiles} now`,
        detail: `To keep your device fast and prevent browser memory crashes, uploads are capped at ${plan.maxBatchFiles} files per batch (${plan.skippedForBatchCap.toLocaleString('en-US')} remaining files can be uploaded in your next batch).`,
      });
    } else if (plan.exceedsRemainingQuota) {
      setSelectionNotice({
        tone: 'amber',
        title: `Selection (${formatBytes(plan.totalSelectedBytes)}) is larger than your ${formatBytes(capacity.remainingBytes)} remaining space`,
        detail: `MediaVault will optimize photos and upload what fits within your ${formatBytes(capacity.quotaBytes)} limit, skipping any files that exceed your remaining quota.`,
      });
    } else {
      setSelectionNotice(null);
    }

    const files = plan.acceptedFiles;
    const batchTotalBytes = files.reduce((sum, f) => sum + Math.max(0, f.size), 0);

    const controller = new AbortController();
    batchAbortRef.current = controller;
    runningRemainingBytesRef.current = knownRemaining;

    setTasks([]);
    setBatch({
      active: true,
      totalFiles: files.length,
      completedFiles: 0,
      failedFiles: 0,
      skippedFiles: 0,
      offlineQueuedFiles: 0,
      totalBytes: batchTotalBytes,
      uploadedBytes: 0,
      currentFileName: files[0]?.name ?? null,
      currentStage: currentlyOnline ? 'Starting upload…' : 'Preparing offline queue…',
      rateLimitSecondsLeft: 0,
      cancelled: false,
    });

    const isNarrowMobile = typeof window !== 'undefined' && window.innerWidth < 768;
    const concurrency = isNarrowMobile ? UPLOAD_CONCURRENCY_MOBILE : UPLOAD_CONCURRENCY_DESKTOP;

    let cursor = 0;
    let anySucceeded = false;

    const worker = async () => {
      while (cursor < files.length) {
        if (controller.signal.aborted) return;
        const index = cursor;
        cursor += 1;
        const file = files[index]!;
        const taskId = `${Date.now()}-${index}-${Math.random().toString(36).slice(2, 8)}`;
        const outcome = await uploadSingleFile(file, taskId, controller.signal);

        if (!mountedRef.current) return;
        if (outcome === 'cancelled') return;

        if (outcome === 'done' || outcome === 'queued_offline') {
          anySucceeded = true;
        }

        setBatch((prev) => ({
          ...prev,
          completedFiles:
            prev.completedFiles + (outcome === 'done' || outcome === 'queued_offline' ? 1 : 0),
          offlineQueuedFiles: prev.offlineQueuedFiles + (outcome === 'queued_offline' ? 1 : 0),
          failedFiles: prev.failedFiles + (outcome === 'error' ? 1 : 0),
          skippedFiles: prev.skippedFiles + (outcome === 'skipped' ? 1 : 0),
          uploadedBytes:
            prev.uploadedBytes + (outcome === 'done' || outcome === 'queued_offline' ? file.size : 0),
        }));
      }
    };

    const workerCount = Math.min(concurrency, files.length);
    await Promise.all(Array.from({ length: workerCount }, () => worker()));

    if (mountedRef.current) {
      setBatch((prev) => ({
        ...prev,
        active: false,
        rateLimitSecondsLeft: 0,
        currentFileName: null,
        currentStage: prev.cancelled ? 'Upload cancelled' : 'Upload finished',
      }));
      if (anySucceeded) {
        onUploadComplete();
      }
    }
  }

  const processedCount = batch.completedFiles + batch.failedFiles + batch.skippedFiles;
  const overallPct =
    batch.totalFiles > 0 ? Math.min(100, Math.round((processedCount / batch.totalFiles) * 100)) : 0;

  return (
    <div className="w-full min-w-0 space-y-3">
      {/* Always-Visible Storage & Remaining Upload Capacity Card (Mobile + Desktop) */}
      <div className="w-full min-w-0 rounded-xl border border-slate-800/90 bg-slate-950/80 p-3.5 sm:p-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 text-xs">
            <HardDrive
              className={`h-4 w-4 ${
                capacity.isFull
                  ? 'text-rose-400'
                  : capacity.isAlmostFull
                    ? 'text-amber-400'
                    : 'text-indigo-400'
              }`}
            />
            <span className="font-semibold text-slate-100">
              {quota
                ? `${formatBytes(capacity.effectiveUsedBytes)} of ${formatBytes(capacity.quotaBytes)} used`
                : 'Checking storage quota…'}
            </span>
          </div>

          <span
            className={`rounded-full px-2.5 py-0.5 text-[11px] font-semibold ${
              capacity.isFull
                ? 'border border-rose-500/40 bg-rose-500/15 text-rose-200'
                : capacity.isAlmostFull
                  ? 'border border-amber-500/40 bg-amber-500/15 text-amber-200'
                  : 'border border-emerald-500/30 bg-emerald-500/10 text-emerald-200'
            }`}
          >
            {quota
              ? capacity.isFull
                ? 'Storage Full (100%)'
                : `${formatBytes(capacity.remainingBytes)} left (${100 - capacity.usedPercent}%)`
              : '10 GB limit'}
          </span>
        </div>

        {/* Multi-segment quota bar (Cloud used + Offline queued) */}
        <div className="mt-2.5 flex h-2 w-full overflow-hidden rounded-full bg-slate-800">
          <div
            className={`h-full transition-all duration-300 ${
              capacity.isFull
                ? 'bg-rose-500'
                : capacity.isAlmostFull
                  ? 'bg-amber-400'
                  : 'bg-indigo-500'
            }`}
            style={{ width: `${capacity.cloudPercent}%` }}
          />
          {capacity.queuedPercent > 0 ? (
            <div
              className="h-full bg-amber-400/80 transition-all duration-300"
              style={{ width: `${capacity.queuedPercent}%` }}
              title={`${formatBytes(capacity.queuedOfflineBytes)} waiting to sync`}
            />
          ) : null}
        </div>

        {/* Estimated Remaining Upload Capacity Pills */}
        <div className="mt-3 grid grid-cols-1 gap-1.5 min-[360px]:grid-cols-3 sm:gap-2">
          <div className="flex min-w-0 items-center gap-1.5 rounded-lg border border-slate-800/90 bg-slate-900/60 px-2 py-1.5 sm:gap-2 sm:px-2.5">
            <ImageIcon className="h-3.5 w-3.5 shrink-0 text-indigo-300" />
            <div className="min-w-0 flex-1">
              <p className="truncate text-[10px] font-semibold text-slate-100 sm:text-[11px]">
                {quota ? `${formatEstimatedCount(capacity.estimatedPhotos)} photos` : '…'}
              </p>
              <p className="truncate text-[9px] text-slate-500">~2.5 MB avg</p>
            </div>
          </div>

          <div className="flex min-w-0 items-center gap-1.5 rounded-lg border border-slate-800/90 bg-slate-900/60 px-2 py-1.5 sm:gap-2 sm:px-2.5">
            <Film className="h-3.5 w-3.5 shrink-0 text-sky-300" />
            <div className="min-w-0 flex-1">
              <p className="truncate text-[10px] font-semibold text-slate-100 sm:text-[11px]">
                {quota ? `${formatEstimatedCount(capacity.estimatedVideos)} videos` : '…'}
              </p>
              <p className="truncate text-[9px] text-slate-500">~50 MB avg</p>
            </div>
          </div>

          <div className="flex min-w-0 items-center gap-1.5 rounded-lg border border-slate-800/90 bg-slate-900/60 px-2 py-1.5 sm:gap-2 sm:px-2.5">
            <FileText className="h-3.5 w-3.5 shrink-0 text-emerald-300" />
            <div className="min-w-0 flex-1">
              <p className="truncate text-[10px] font-semibold text-slate-100 sm:text-[11px]">
                {quota ? `${formatEstimatedCount(capacity.estimatedFiles)} files` : '…'}
              </p>
              <p className="truncate text-[9px] text-slate-500">~5 MB avg</p>
            </div>
          </div>
        </div>

        <p className="mt-2 text-[10px] text-slate-500">
          Estimated remaining capacity for your {formatBytes(capacity.quotaBytes)} vault · Up to{' '}
          <span className="font-medium text-slate-300">{maxBatchLimit} files per batch</span> ·
          Max {isOnline ? '500 MB' : '200 MB'} per file
          {capacity.queuedOfflineBytes > 0
            ? ` · Includes ${formatBytes(capacity.queuedOfflineBytes)} queued offline`
            : ''}
        </p>
      </div>

      {/* Batch Guard / Quota Warning Banner */}
      {selectionNotice ? (
        <div
          role="alert"
          className={`flex items-start justify-between gap-3 rounded-xl border px-3.5 py-3 text-xs ${
            selectionNotice.tone === 'rose'
              ? 'border-rose-500/40 bg-rose-500/10 text-rose-100'
              : 'border-amber-500/40 bg-amber-500/10 text-amber-100'
          }`}
        >
          <div className="flex items-start gap-2.5">
            <AlertTriangle
              className={`mt-0.5 h-4 w-4 shrink-0 ${
                selectionNotice.tone === 'rose' ? 'text-rose-400' : 'text-amber-300'
              }`}
            />
            <div className="space-y-0.5">
              <p className="font-semibold">{selectionNotice.title}</p>
              <p className="text-[11px] leading-relaxed opacity-90">{selectionNotice.detail}</p>
            </div>
          </div>
          <button
            type="button"
            onClick={() => setSelectionNotice(null)}
            aria-label="Dismiss upload notice"
            className="rounded p-1 opacity-70 hover:opacity-100"
          >
            <X className="h-3.5 w-3.5" />
          </button>
        </div>
      ) : null}

      {/* Upload Dropzone */}
      <div
        onDragOver={(e) => {
          e.preventDefault();
          if (!capacity.isFull && !batch.active) setDragging(true);
        }}
        onDragLeave={() => setDragging(false)}
        onDrop={(e) => {
          e.preventDefault();
          setDragging(false);
          if (!capacity.isFull) void processFiles(e.dataTransfer.files);
        }}
        onClick={() => {
          if (!capacity.isFull && !batch.active) inputRef.current?.click();
        }}
        role="button"
        tabIndex={capacity.isFull || batch.active ? -1 : 0}
        aria-disabled={capacity.isFull || batch.active}
        onKeyDown={(e) => {
          if ((e.key === 'Enter' || e.key === ' ') && !capacity.isFull && !batch.active) {
            inputRef.current?.click();
          }
        }}
        className={`flex flex-col items-center justify-center rounded-xl border border-dashed px-4 py-5 text-center transition sm:px-6 sm:py-6 ${
          capacity.isFull
            ? 'cursor-not-allowed border-rose-500/35 bg-rose-500/[0.04] opacity-75'
            : batch.active
              ? 'cursor-progress border-indigo-400/60 bg-indigo-500/10'
              : dragging
                ? 'cursor-pointer border-indigo-400 bg-indigo-500/15'
                : !isOnline
                  ? 'cursor-pointer border-amber-500/40 bg-amber-500/[0.06] hover:border-amber-400/60 hover:bg-amber-500/10'
                  : 'cursor-pointer border-slate-800 bg-slate-900/40 hover:border-slate-700 hover:bg-slate-900/70'
        }`}
      >
        {batch.active ? (
          <>
            <Loader2 className="mb-2 h-7 w-7 animate-spin text-indigo-400" />
            <p className="text-sm font-semibold text-white">
              {batch.rateLimitSecondsLeft > 0
                ? `Pausing ${batch.rateLimitSecondsLeft}s for rate limit…`
                : isOnline
                  ? `Uploading ${processedCount} of ${batch.totalFiles} files (${overallPct}%)…`
                  : `Saving ${processedCount} of ${batch.totalFiles} files offline (${overallPct}%)…`}
            </p>
            <p className="mt-1 max-w-full truncate text-xs text-indigo-200/80 sm:max-w-md">
              {batch.currentFileName
                ? `${batch.currentStage} · ${batch.currentFileName}`
                : batch.currentStage}
            </p>
          </>
        ) : capacity.isFull ? (
          <>
            <AlertTriangle className="mb-2 h-7 w-7 text-rose-400" />
            <p className="text-sm font-semibold text-rose-200">
              Storage full ({formatBytes(capacity.quotaBytes)} limit reached)
            </p>
            <p className="mt-1 text-xs text-slate-400">
              Empty Trash permanently to free up space before uploading new files.
            </p>
          </>
        ) : (
          <>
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
                ? `Up to ${MAX_FILES_PER_BATCH_ONLINE} files per batch · Instant WebP thumbnails · Magic bytes verified`
                : `Up to ${MAX_FILES_PER_BATCH_OFFLINE} files per offline batch (200 MB/file) · Auto-syncs when online`}
            </p>
          </>
        )}

        <input
          ref={inputRef}
          type="file"
          multiple
          disabled={capacity.isFull || batch.active}
          className="hidden"
          onChange={(e) => {
            if (e.target.files) {
              void processFiles(e.target.files);
              e.target.value = '';
            }
          }}
        />
      </div>

      {/* Rich Live Batch Uploading Indicator Card */}
      {(batch.active || tasks.length > 0) && (
        <div
          role="status"
          aria-live="polite"
          className={`space-y-3 rounded-xl border p-3.5 ${
            batch.active
              ? 'border-indigo-500/45 bg-indigo-950/35'
              : 'border-slate-800 bg-slate-950/75'
          }`}
        >
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
            <div className="flex items-center gap-2">
              {batch.active ? (
                batch.rateLimitSecondsLeft > 0 ? (
                  <PauseCircle className="h-4 w-4 text-amber-300" />
                ) : (
                  <Loader2 className="h-4 w-4 animate-spin text-indigo-400" />
                )
              ) : (
                <CheckCircle2 className="h-4 w-4 text-emerald-400" />
              )}
              <span className="font-semibold text-slate-100">
                {batch.active
                  ? batch.rateLimitSecondsLeft > 0
                    ? `Rate-limit cooldown (${batch.rateLimitSecondsLeft}s)`
                    : `Uploading ${processedCount} of ${batch.totalFiles} files (${overallPct}%)`
                  : batch.totalFiles > 0
                    ? batch.cancelled
                      ? `Upload cancelled (${batch.completedFiles} of ${batch.totalFiles} completed)`
                      : `Finished: ${batch.completedFiles} of ${batch.totalFiles} uploaded`
                    : 'Recent Uploads'}
              </span>
            </div>

            <div className="flex items-center gap-2">
              {batch.active ? (
                <button
                  type="button"
                  onClick={handleCancelBatch}
                  className="rounded-lg border border-rose-500/40 bg-rose-500/15 px-2.5 py-1 text-[11px] font-semibold text-rose-200 hover:bg-rose-500/25"
                >
                  Cancel
                </button>
              ) : (
                <button
                  type="button"
                  onClick={() => {
                    setTasks([]);
                    setBatch(INITIAL_BATCH_STATE);
                  }}
                  className="text-slate-500 hover:text-slate-300"
                >
                  Clear
                </button>
              )}
            </div>
          </div>

          {/* Overall Batch Progress Bar & Summary Counters */}
          {batch.totalFiles > 0 ? (
            <div className="space-y-1.5">
              <div className="h-2 w-full overflow-hidden rounded-full bg-slate-800">
                <div
                  className={`h-full transition-all duration-300 ${
                    batch.active
                      ? batch.rateLimitSecondsLeft > 0
                        ? 'bg-amber-400'
                        : 'bg-indigo-500'
                      : batch.failedFiles > 0 || batch.skippedFiles > 0
                        ? 'bg-amber-400'
                        : 'bg-emerald-500'
                  }`}
                  style={{ width: `${Math.max(batch.active ? 4 : 0, overallPct)}%` }}
                />
              </div>
              <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-400">
                <span>
                  {formatBytes(batch.uploadedBytes)} / {formatBytes(batch.totalBytes)}
                </span>
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-emerald-300">{batch.completedFiles} done</span>
                  {batch.active ? (
                    <span className="text-indigo-300">
                      {Math.max(0, batch.totalFiles - processedCount)} remaining
                    </span>
                  ) : null}
                  {batch.skippedFiles > 0 ? (
                    <span className="text-amber-300">{batch.skippedFiles} skipped (quota)</span>
                  ) : null}
                  {batch.failedFiles > 0 ? (
                    <span className="text-rose-300">{batch.failedFiles} failed</span>
                  ) : null}
                </div>
              </div>
            </div>
          ) : null}

          {/* Windowed Per-File Rows (capped at 12 rows so mobile DOM stays buttery smooth) */}
          {tasks.length > 0 ? (
            <div className="max-h-56 space-y-2 overflow-y-auto border-t border-slate-800/80 pt-2.5">
              {tasks.map((t) => (
                <div key={t.localId} className="space-y-1 text-xs">
                  <div className="flex items-center justify-between gap-2">
                    <span className="truncate font-medium text-slate-200">{t.name}</span>
                    <span className="flex shrink-0 items-center gap-1.5 text-slate-400">
                      <span>{formatBytes(t.size)}</span>
                      {t.stage === 'done' && (
                        <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400" />
                      )}
                      {t.stage === 'queued_offline' && (
                        <span className="inline-flex items-center gap-1 text-amber-300">
                          <CloudOff className="h-3.5 w-3.5" />
                          Saved offline
                        </span>
                      )}
                      {t.stage === 'skipped' && (
                        <span className="inline-flex items-center gap-1 text-amber-300">
                          <AlertTriangle className="h-3.5 w-3.5" />
                          Skipped
                        </span>
                      )}
                      {t.stage === 'error' && <XCircle className="h-3.5 w-3.5 text-rose-400" />}
                      {t.stage !== 'done' &&
                        t.stage !== 'queued_offline' &&
                        t.stage !== 'skipped' &&
                        t.stage !== 'error' && (
                          <span className="inline-flex items-center gap-1 capitalize text-indigo-300">
                            <Loader2 className="h-3 w-3 animate-spin" />
                            {t.stage === 'queued' ? 'Queued' : `${t.stage} (${t.progress}%)`}
                          </span>
                        )}
                    </span>
                  </div>
                  {t.stage === 'error' || t.stage === 'skipped' ? (
                    <p
                      className={`text-[11px] ${
                        t.stage === 'skipped' ? 'text-amber-300/90' : 'text-rose-400'
                      }`}
                    >
                      {t.error}
                    </p>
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
          ) : null}
        </div>
      )}

      {/* Sticky Floating Uploading Pill (stays visible when scrolling on mobile & desktop) */}
      {batch.active ? (
        <div
          role="status"
          aria-live="polite"
          className="fixed bottom-[calc(4.5rem+env(safe-area-inset-bottom))] left-1/2 z-40 w-[calc(100%-1.5rem)] max-w-md -translate-x-1/2 rounded-2xl border border-indigo-400/40 bg-slate-950/95 px-3.5 py-3 shadow-2xl backdrop-blur-xl sm:px-4 md:bottom-5 md:left-auto md:right-6 md:translate-x-0"
        >
          <div className="flex items-center justify-between gap-3">
            <div className="flex min-w-0 items-center gap-2.5">
              <Loader2 className="h-4 w-4 shrink-0 animate-spin text-indigo-400" />
              <div className="min-w-0">
                <p className="truncate text-xs font-semibold text-white">
                  {batch.rateLimitSecondsLeft > 0
                    ? `Rate-limit pause (${batch.rateLimitSecondsLeft}s)…`
                    : `Uploading ${processedCount} of ${batch.totalFiles} (${overallPct}%)`}
                </p>
                <p className="truncate text-[10px] text-slate-400">
                  {batch.currentFileName ?? batch.currentStage}
                </p>
              </div>
            </div>
            <button
              type="button"
              onClick={handleCancelBatch}
              className="shrink-0 rounded-lg border border-rose-500/35 bg-rose-500/15 px-2.5 py-1 text-[10px] font-semibold text-rose-200 hover:bg-rose-500/25"
            >
              Cancel
            </button>
          </div>
          <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-slate-800">
            <div
              className={`h-full transition-all duration-300 ${
                batch.rateLimitSecondsLeft > 0 ? 'bg-amber-400' : 'bg-indigo-500'
              }`}
              style={{ width: `${Math.max(5, overallPct)}%` }}
            />
          </div>
        </div>
      ) : null}
    </div>
  );
}
