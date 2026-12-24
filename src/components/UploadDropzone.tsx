'use client';

import { useEffect, useRef, useState } from 'react';
import type { User } from 'firebase/auth';
import { CheckCircle2, CloudUpload, XCircle } from 'lucide-react';
import {
  completeUpload,
  requestUploadUrl,
  uploadDirectToR2,
} from '@/lib/api-client';
import { formatBytes, prepareFileForUpload } from '@/lib/client-media';
import type { PublicMediaItem } from '@/lib/media-handlers';

interface UploadTask {
  localId: string;
  name: string;
  size: number;
  stage: 'queued' | 'preparing' | 'uploading' | 'verifying' | 'done' | 'error';
  progress: number;
  error?: string;
}

interface UploadDropzoneProps {
  user: User;
  onItemUploaded?: (item: PublicMediaItem) => void;
  onUploadComplete: () => void;
}

const UPLOAD_CONCURRENCY = 3;

export function UploadDropzone({
  user,
  onItemUploaded,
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
    try {
      updateTask(task.localId, { stage: 'preparing', progress: 5 });

      // 1. Hardware-accelerated thumbnail + smart compression (skips already-small files)
      const prepared = await prepareFileForUpload(rawFile);
      updateTask(task.localId, {
        size: prepared.file.size,
        stage: 'uploading',
        progress: 12,
      });

      // 2. Request short-lived presigned PUT URL(s) from Next.js API
      const ticket = await requestUploadUrl(user, {
        fileName: prepared.file.name,
        mimeType: prepared.mimeType,
        fileSize: prepared.file.size,
        width: prepared.width,
        height: prepared.height,
        durationMs: prepared.durationMs,
        thumbSize: prepared.thumbBlob?.size,
      });

      // 3. Upload main file AND WebP thumbnail directly to private Cloudflare R2 IN PARALLEL
      let uploadedThumb = false;
      const mainUploadPromise = uploadDirectToR2(
        ticket.uploadUrl,
        prepared.file,
        prepared.mimeType,
        (pct) => {
          updateTask(task.localId, {
            progress: Math.min(90, Math.round(12 + pct * 0.78)),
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
                // Non-fatal: main upload still completes even if optional thumbnail upload fails
                uploadedThumb = false;
              })
          : Promise.resolve();

      await Promise.all([mainUploadPromise, thumbUploadPromise]);

      // 4. Trigger single-round-trip server-side R2 size & magic-byte verification -> active
      updateTask(task.localId, { stage: 'verifying', progress: 95 });
      const { item } = await completeUpload(user, {
        mediaId: ticket.mediaId,
        uploadedThumb,
      });

      updateTask(task.localId, { stage: 'done', progress: 100 });
      if (mountedRef.current) {
        onItemUploaded?.(item);
      }
      return true;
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
      stage: idx < UPLOAD_CONCURRENCY ? 'preparing' : 'queued',
      progress: idx < UPLOAD_CONCURRENCY ? 5 : 0,
    }));
    setTasks((prev) => [...initial, ...prev].slice(0, 16));

    // Parallel worker pool (up to 3 concurrent direct-to-R2 uploads)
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
            : 'border-slate-800 bg-slate-900/40 hover:border-slate-700 hover:bg-slate-900/70'
        }`}
      >
        <CloudUpload className="mb-2 h-7 w-7 text-indigo-400" />
        <p className="text-sm font-medium text-slate-200">
          Drop images, videos, or files here — or click to browse
        </p>
        <p className="mt-1 text-xs text-slate-500">
          Parallel direct R2 uploads · Instant WebP thumbnails · Magic bytes verified server-side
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
                  {t.stage === 'error' && <XCircle className="h-3.5 w-3.5 text-rose-400" />}
                  {t.stage !== 'done' && t.stage !== 'error' && (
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
                      t.stage === 'done' ? 'bg-emerald-500' : 'bg-indigo-500'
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
