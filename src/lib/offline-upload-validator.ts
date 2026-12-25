import {
  ALL_ALLOWED_MIMES,
  classifyMime,
  isSafeInlineMime,
  sanitizeFileName,
  verifyFileMagicBytes,
} from './magic-bytes';
import { DEFAULT_MAX_UPLOAD_BYTES } from './validation';

// Safe per-file cap for offline IndexedDB queuing/pinning (prevents iOS full-origin eviction/OOM).
// Online direct-to-R2 uploads continue to allow the full 500 MB limit.
export const OFFLINE_MAX_FILE_BYTES = 200 * 1024 * 1024; // 200 MB
const OFFLINE_STORAGE_MIN_HEADROOM_BYTES = 50 * 1024 * 1024; // Keep at least 50 MB free

const EXTENSION_MIME_FALLBACK: Record<string, string> = {
  jpg: 'image/jpeg',
  jpeg: 'image/jpeg',
  png: 'image/png',
  webp: 'image/webp',
  gif: 'image/gif',
  avif: 'image/avif',
  mp4: 'video/mp4',
  m4v: 'video/mp4',
  webm: 'video/webm',
  mov: 'video/quicktime',
  pdf: 'application/pdf',
  zip: 'application/zip',
  docx: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
  xlsx: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
  pptx: 'application/vnd.openxmlformats-officedocument.presentationml.presentation',
  txt: 'text/plain',
  csv: 'text/csv',
  json: 'application/json',
};

/**
 * Resolves a browser File's MIME type safely when mobile/desktop pickers report empty `file.type`
 * or non-standard aliases like `image/jpg`. Always paired with `verifyFileMagicBytes` before trust.
 */
export function resolveSafeUploadMime(fileName: string, rawMime: string): string | null {
  let normalized = rawMime.toLowerCase().trim();
  if (normalized === 'image/jpg') {
    normalized = 'image/jpeg';
  }
  if (normalized && ALL_ALLOWED_MIMES.has(normalized)) {
    return normalized;
  }
  if (!normalized || normalized === 'application/octet-stream') {
    const dotIdx = fileName.lastIndexOf('.');
    if (dotIdx > 0 && dotIdx < fileName.length - 1) {
      const ext = fileName.slice(dotIdx + 1).toLowerCase();
      const mapped = EXTENSION_MIME_FALLBACK[ext];
      if (mapped && ALL_ALLOWED_MIMES.has(mapped)) {
        return mapped;
      }
    }
  }
  return null;
}

export type PreUploadValidationResult =
  | {
      ok: true;
      resolvedMime: string;
      verifiedMime: string;
      category: 'image' | 'video' | 'file';
      safeName: string;
    }
  | {
      ok: false;
      reason: string;
    };

/**
 * Validates file size, filename bounds, allowlisted MIME, and leading 4 KB magic bytes
 * BEFORE `prepareFileForUpload` ever touches `createImageBitmap`, `<img>`, `<canvas>`, or `<video>`.
 * Prevents spoofed SVG/HTML/executables from ever being decoded in the browser.
 */
export async function validateFileBeforePrepare(
  file: Pick<File, 'name' | 'type' | 'size' | 'slice'>,
  maxBytes: number = DEFAULT_MAX_UPLOAD_BYTES
): Promise<PreUploadValidationResult> {
  if (!file.name || file.name.trim().length === 0) {
    return { ok: false, reason: 'File name is missing.' };
  }
  if (file.name.trim().length > 255) {
    return { ok: false, reason: 'File name exceeds the 255-character limit.' };
  }
  if (!Number.isFinite(file.size) || file.size <= 0) {
    return { ok: false, reason: 'Empty files cannot be uploaded.' };
  }
  if (file.size > maxBytes) {
    const maxMb = Math.round(maxBytes / (1024 * 1024));
    return {
      ok: false,
      reason: `File exceeds the ${maxMb} MB limit for this upload mode.`,
    };
  }

  const resolvedMime = resolveSafeUploadMime(file.name, file.type || '');
  if (!resolvedMime) {
    return { ok: false, reason: 'File type is not supported or allowed.' };
  }

  const category = classifyMime(resolvedMime);
  if (!category) {
    return { ok: false, reason: 'File type is not supported or allowed.' };
  }

  let headBytes: Uint8Array;
  try {
    const buf = await file.slice(0, 4096).arrayBuffer();
    headBytes = new Uint8Array(buf);
  } catch {
    return { ok: false, reason: 'Could not read file bytes from device storage.' };
  }

  const magic = verifyFileMagicBytes(headBytes, resolvedMime);
  if (!magic.valid || !magic.verifiedMime) {
    return {
      ok: false,
      reason:
        'File content failed binary safety verification (disguised or unsupported payload rejected).',
    };
  }

  return {
    ok: true,
    resolvedMime,
    verifiedMime: magic.verifiedMime,
    category,
    safeName: sanitizeFileName(file.name),
  };
}

export async function checkOfflineStorageBudget(
  requiredBytes: number,
  maxPerFileBytes: number = OFFLINE_MAX_FILE_BYTES
): Promise<{ ok: true } | { ok: false; reason: string }> {
  if (requiredBytes > maxPerFileBytes) {
    const capMb = Math.round(maxPerFileBytes / (1024 * 1024));
    return {
      ok: false,
      reason: `Files larger than ${capMb} MB require an internet connection to upload or save offline.`,
    };
  }

  if (typeof navigator !== 'undefined' && navigator.storage?.estimate) {
    try {
      const est = await navigator.storage.estimate();
      if (typeof est.quota === 'number' && typeof est.usage === 'number' && est.quota > 0) {
        const remaining = est.quota - est.usage;
        const safetyBuffer = Math.min(OFFLINE_STORAGE_MIN_HEADROOM_BYTES, est.quota * 0.15);
        if (requiredBytes + safetyBuffer > remaining) {
          return {
            ok: false,
            reason:
              'Not enough offline browser storage remaining on this device. Clear offline cache or connect to sync.',
          };
        }
      }
    } catch {
      // Continue if estimate API is unavailable
    }
  }

  return { ok: true };
}

/**
 * Wraps non-media offline download blobs as `application/octet-stream` so mobile Safari
 * never renders a same-origin `blob:` PDF or document inline on MediaVault's origin.
 */
export function createSafeOfflineDownloadBlob(blob: Blob, verifiedMime: string): Blob {
  if (isSafeInlineMime(verifiedMime)) {
    return blob;
  }
  return new Blob([blob], { type: 'application/octet-stream' });
}
