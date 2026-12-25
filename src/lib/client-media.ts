'use client';

export interface PreparedUpload {
  file: File;
  mimeType: string;
  width?: number;
  height?: number;
  durationMs?: number;
  thumbBlob?: Blob;
}

const COMPRESSIBLE_IMAGE_MIMES = new Set(['image/jpeg', 'image/png', 'image/webp']);
const IMAGE_COMPRESS_MIN_BYTES = 1_500_000; // Skip slow JS re-encode for already-compact images (< 1.5 MB)
const IMAGE_MAX_DIMENSION = 2560;
const THUMB_MAX_DIMENSION = 480;
const THUMB_MIN_SOURCE_BYTES = 40_000; // Build fast WebP grid thumbnail for any raster image > 40 KB
const MAX_THUMB_BYTES = 2_097_152; // 2 MB server cap
const VIDEO_POSTER_TIMEOUT_MS = 3_000;

interface DecodedImageSource {
  width: number;
  height: number;
  drawToCanvas: (ctx: CanvasRenderingContext2D | OffscreenCanvasRenderingContext2D, w: number, h: number) => void;
  close: () => void;
}

async function decodeImageSource(blob: Blob): Promise<DecodedImageSource | null> {
  // Fast hardware-accelerated path (modern Chrome, Edge, Safari, Firefox)
  if (typeof createImageBitmap === 'function') {
    try {
      const bitmap = await createImageBitmap(blob);
      return {
        width: bitmap.width,
        height: bitmap.height,
        drawToCanvas: (ctx, w, h) => {
          ctx.drawImage(bitmap, 0, 0, w, h);
        },
        close: () => bitmap.close(),
      };
    } catch {
      // Fall through to HTMLImageElement fallback
    }
  }

  const url = URL.createObjectURL(blob);
  try {
    const img = await new Promise<HTMLImageElement | null>((resolve) => {
      const el = new Image();
      el.onload = () => resolve(el);
      el.onerror = () => resolve(null);
      el.src = url;
    });
    if (!img) {
      URL.revokeObjectURL(url);
      return null;
    }
    return {
      width: img.naturalWidth,
      height: img.naturalHeight,
      drawToCanvas: (ctx, w, h) => {
        ctx.drawImage(img, 0, 0, w, h);
      },
      close: () => URL.revokeObjectURL(url),
    };
  } catch {
    URL.revokeObjectURL(url);
    return null;
  }
}

async function encodeWebpThumbnailFromSource(
  source: DecodedImageSource,
  maxDim = THUMB_MAX_DIMENSION
): Promise<Blob | undefined> {
  if (source.width <= 0 || source.height <= 0) return undefined;
  const scale = Math.min(1, maxDim / Math.max(source.width, source.height));
  const w = Math.max(1, Math.round(source.width * scale));
  const h = Math.max(1, Math.round(source.height * scale));

  // Prefer OffscreenCanvas when available for minimal main-thread overhead
  if (typeof OffscreenCanvas !== 'undefined') {
    try {
      const canvas = new OffscreenCanvas(w, h);
      const ctx = canvas.getContext('2d');
      if (ctx) {
        ctx.imageSmoothingEnabled = true;
        ctx.imageSmoothingQuality = 'medium';
        source.drawToCanvas(ctx, w, h);
        const blob = await canvas.convertToBlob({ type: 'image/webp', quality: 0.78 });
        if (blob.type === 'image/webp' && blob.size > 0 && blob.size <= MAX_THUMB_BYTES) {
          return blob;
        }
      }
    } catch {
      // Fall back to standard <canvas>
    }
  }

  try {
    const canvas = document.createElement('canvas');
    canvas.width = w;
    canvas.height = h;
    const ctx = canvas.getContext('2d');
    if (!ctx) return undefined;
    ctx.imageSmoothingEnabled = true;
    ctx.imageSmoothingQuality = 'medium';
    source.drawToCanvas(ctx, w, h);
    const blob = await new Promise<Blob | null>((resolve) => {
      canvas.toBlob((out) => resolve(out), 'image/webp', 0.78);
    });
    if (blob && blob.type === 'image/webp' && blob.size > 0 && blob.size <= MAX_THUMB_BYTES) {
      return blob;
    }
  } catch {
    // Non-fatal: original image can still be used
  }
  return undefined;
}

/**
 * Generates a compact WebP poster frame from a local video file with a strict 3s fail-safe timeout
 * so unsupported codecs (e.g. HEVC .mov in Chrome) never stall uploads.
 */
async function extractVideoPoster(
  file: File
): Promise<{ thumbBlob?: Blob; width?: number; height?: number; durationMs?: number }> {
  const url = URL.createObjectURL(file);
  try {
    return await new Promise((resolve) => {
      let settled = false;
      const video = document.createElement('video');
      video.muted = true;
      video.playsInline = true;
      video.preload = 'metadata';

      const finish = (meta: {
        thumbBlob?: Blob;
        width?: number;
        height?: number;
        durationMs?: number;
      }) => {
        if (settled) return;
        settled = true;
        window.clearTimeout(timeoutId);
        video.onloadedmetadata = null;
        video.onloadeddata = null;
        video.onseeked = null;
        video.onerror = null;
        video.removeAttribute('src');
        video.load();
        resolve(meta);
      };

      const baseMeta = () => ({
        width: video.videoWidth || undefined,
        height: video.videoHeight || undefined,
        durationMs: Number.isFinite(video.duration)
          ? Math.round(video.duration * 1000)
          : undefined,
      });

      const captureFrame = () => {
        const meta = baseMeta();
        if (!video.videoWidth || !video.videoHeight) {
          finish(meta);
          return;
        }
        const scale = Math.min(
          1,
          THUMB_MAX_DIMENSION / Math.max(video.videoWidth, video.videoHeight)
        );
        const w = Math.max(1, Math.round(video.videoWidth * scale));
        const h = Math.max(1, Math.round(video.videoHeight * scale));
        const canvas = document.createElement('canvas');
        canvas.width = w;
        canvas.height = h;
        const ctx = canvas.getContext('2d');
        if (!ctx) {
          finish(meta);
          return;
        }
        try {
          ctx.drawImage(video, 0, 0, w, h);
          canvas.toBlob(
            (blob) => {
              const validThumb =
                blob && blob.type === 'image/webp' && blob.size > 0 && blob.size <= MAX_THUMB_BYTES
                  ? blob
                  : undefined;
              finish({ ...meta, thumbBlob: validThumb });
            },
            'image/webp',
            0.78
          );
        } catch {
          finish(meta);
        }
      };

      const timeoutId = window.setTimeout(() => {
        finish(baseMeta());
      }, VIDEO_POSTER_TIMEOUT_MS);

      video.onerror = () => finish({});

      video.onloadedmetadata = () => {
        const duration = Number.isFinite(video.duration) ? video.duration : 0;
        const targetTime = duration > 0.4 ? Math.min(0.5, duration / 4) : 0;
        if (targetTime > 0) {
          try {
            video.currentTime = targetTime;
          } catch {
            // Fall through to onloadeddata capture
          }
        }
      };

      video.onseeked = () => captureFrame();
      video.onloadeddata = () => {
        const duration = Number.isFinite(video.duration) ? video.duration : 0;
        if (duration <= 0.4) {
          captureFrame();
        }
      };

      video.src = url;
    });
  } finally {
    URL.revokeObjectURL(url);
  }
}

export async function prepareFileForUpload(
  rawFile: File,
  overrideMime?: string
): Promise<PreparedUpload> {
  const mime = (overrideMime || rawFile.type || 'application/octet-stream').toLowerCase().trim();

  // Fast-path: raster images (single hardware bitmap decode + instant WebP thumbnail,
  // dynamic-imported full compression only for large > 1.5 MB or > 2560px images)
  if (mime.startsWith('image/')) {
    const decoded = await decodeImageSource(rawFile);
    let finalFile = rawFile;
    let finalMime = mime;
    let width = decoded?.width;
    let height = decoded?.height;
    let thumbBlob: Blob | undefined;

    try {
      const needsCompression =
        COMPRESSIBLE_IMAGE_MIMES.has(mime) &&
        (rawFile.size > IMAGE_COMPRESS_MIN_BYTES ||
          (width !== undefined &&
            height !== undefined &&
            Math.max(width, height) > IMAGE_MAX_DIMENSION));

      // Build tiny ~20 KB WebP grid thumbnail immediately from the already-decoded bitmap
      if (
        decoded &&
        (rawFile.size > THUMB_MIN_SOURCE_BYTES ||
          Math.max(decoded.width, decoded.height) > THUMB_MAX_DIMENSION)
      ) {
        thumbBlob = await encodeWebpThumbnailFromSource(decoded);
      }

      if (needsCompression) {
        try {
          const { default: imageCompression } = await import('browser-image-compression');
          const compressed = await imageCompression(rawFile, {
            maxSizeMB: 3.5,
            maxWidthOrHeight: IMAGE_MAX_DIMENSION,
            // Disabled to maintain strict `worker-src 'self'` CSP without allowing `blob:` workers
            useWebWorker: false,
            preserveExif: false,
          });
          // Only replace original if compression genuinely reduced size
          if (compressed.size > 0 && compressed.size < rawFile.size) {
            const candidateMime = (compressed.type || mime).toLowerCase();
            finalFile = new File([compressed], rawFile.name, { type: candidateMime });
            finalMime = candidateMime;
            const resized = await decodeImageSource(finalFile);
            if (resized) {
              width = resized.width;
              height = resized.height;
              resized.close();
            }
          }
        } catch {
          // Keep original file if compression fails
        }
      }
    } finally {
      decoded?.close();
    }

    // Never upload a thumbnail larger than the original image itself
    if (thumbBlob && thumbBlob.size >= finalFile.size) {
      thumbBlob = undefined;
    }

    return {
      file: finalFile,
      mimeType: finalMime,
      width,
      height,
      thumbBlob,
    };
  }

  // Videos: extract poster frame with strict 3s fail-safe timeout
  if (mime.startsWith('video/')) {
    const videoMeta = await extractVideoPoster(rawFile);
    return {
      file: rawFile,
      mimeType: mime,
      ...videoMeta,
    };
  }

  // Non-media files (PDF, ZIP, Office, CSV, JSON, TXT): zero-delay pass-through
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

export function formatDuration(durationMs: number | null | undefined): string | null {
  if (!durationMs || !Number.isFinite(durationMs) || durationMs <= 0) return null;
  const totalSec = Math.max(1, Math.round(durationMs / 1000));
  const hrs = Math.floor(totalSec / 3600);
  const mins = Math.floor((totalSec % 3600) / 60);
  const secs = totalSec % 60;
  if (hrs > 0) {
    return `${hrs}:${String(mins).padStart(2, '0')}:${String(secs).padStart(2, '0')}`;
  }
  return `${mins}:${String(secs).padStart(2, '0')}`;
}
