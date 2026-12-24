'use client';

import imageCompression from 'browser-image-compression';

export interface PreparedUpload {
  file: File;
  mimeType: string;
  width?: number;
  height?: number;
  durationMs?: number;
  thumbBlob?: Blob;
}

const COMPRESSIBLE_IMAGE_MIMES = new Set(['image/jpeg', 'image/png', 'image/webp']);

async function readImageDimensions(blob: Blob): Promise<{ width: number; height: number } | null> {
  const url = URL.createObjectURL(blob);
  try {
    return await new Promise((resolve) => {
      const img = new Image();
      img.onload = () => resolve({ width: img.naturalWidth, height: img.naturalHeight });
      img.onerror = () => resolve(null);
      img.src = url;
    });
  } finally {
    URL.revokeObjectURL(url);
  }
}

/**
 * Generates a compact WebP poster frame from a local video file via <video> + <canvas>.
 * Sent to R2 via a separate signed thumbnail PUT and verified server-side as valid WebP.
 */
async function extractVideoPoster(
  file: File
): Promise<{ thumbBlob?: Blob; width?: number; height?: number; durationMs?: number }> {
  const url = URL.createObjectURL(file);
  try {
    return await new Promise((resolve) => {
      const video = document.createElement('video');
      video.muted = true;
      video.playsInline = true;
      video.preload = 'metadata';

      const cleanup = () => {
        video.removeAttribute('src');
        video.load();
      };

      video.onerror = () => {
        cleanup();
        resolve({});
      };

      video.onloadeddata = () => {
        const targetTime = Math.min(1, Number.isFinite(video.duration) ? video.duration / 4 : 0);
        video.currentTime = targetTime;
      };

      video.onseeked = () => {
        const maxDim = 400;
        const scale = Math.min(
          1,
          maxDim / Math.max(video.videoWidth || 1, video.videoHeight || 1)
        );
        const w = Math.max(1, Math.round((video.videoWidth || 320) * scale));
        const h = Math.max(1, Math.round((video.videoHeight || 180) * scale));
        const canvas = document.createElement('canvas');
        canvas.width = w;
        canvas.height = h;
        const ctx = canvas.getContext('2d');
        if (!ctx) {
          cleanup();
          resolve({
            width: video.videoWidth || undefined,
            height: video.videoHeight || undefined,
            durationMs: Number.isFinite(video.duration)
              ? Math.round(video.duration * 1000)
              : undefined,
          });
          return;
        }
        ctx.drawImage(video, 0, 0, w, h);
        canvas.toBlob(
          (blob) => {
            const meta = {
              thumbBlob: blob ?? undefined,
              width: video.videoWidth || undefined,
              height: video.videoHeight || undefined,
              durationMs: Number.isFinite(video.duration)
                ? Math.round(video.duration * 1000)
                : undefined,
            };
            cleanup();
            resolve(meta);
          },
          'image/webp',
          0.8
        );
      };

      video.src = url;
    });
  } finally {
    URL.revokeObjectURL(url);
  }
}

export async function prepareFileForUpload(rawFile: File): Promise<PreparedUpload> {
  const mime = rawFile.type.toLowerCase().trim() || 'application/octet-stream';

  // Compress large raster images client-side before requesting presigned R2 URL
  if (COMPRESSIBLE_IMAGE_MIMES.has(mime) && rawFile.size > 300_000) {
    try {
      const compressed = await imageCompression(rawFile, {
        maxSizeMB: 4,
        maxWidthOrHeight: 2560,
        useWebWorker: true,
        preserveExif: false,
      });
      const finalFile = new File([compressed], rawFile.name, {
        type: compressed.type || mime,
      });
      const dims = await readImageDimensions(finalFile);

      // Also build a 400px WebP grid thumbnail locally (re-verified server-side)
      const thumbRaw = await imageCompression(finalFile, {
        maxSizeMB: 0.15,
        maxWidthOrHeight: 400,
        fileType: 'image/webp',
        useWebWorker: true,
      }).catch(() => undefined);

      return {
        file: finalFile,
        mimeType: finalFile.type.toLowerCase(),
        width: dims?.width,
        height: dims?.height,
        thumbBlob: thumbRaw?.type === 'image/webp' ? thumbRaw : undefined,
      };
    } catch {
      // Fall back to original image if compression fails
    }
  }

  if (mime.startsWith('image/')) {
    const dims = await readImageDimensions(rawFile);
    return {
      file: rawFile,
      mimeType: mime,
      width: dims?.width,
      height: dims?.height,
    };
  }

  if (mime.startsWith('video/')) {
    const videoMeta = await extractVideoPoster(rawFile);
    return {
      file: rawFile,
      mimeType: mime,
      ...videoMeta,
    };
  }

  return { file: rawFile, mimeType: mime };
}

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  const units = ['KB', 'MB', 'GB', 'TB'];
  let val = bytes / 1024;
  let idx = 0;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx += 1;
  }
  return `${val.toFixed(val >= 100 ? 0 : 1)} ${units[idx]}`;
}
