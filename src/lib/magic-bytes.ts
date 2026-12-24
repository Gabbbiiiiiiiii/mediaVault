import type { MediaCategory } from '@/db/schema';

export const ALLOWED_IMAGE_MIMES = new Set([
  'image/jpeg',
  'image/png',
  'image/webp',
  'image/gif',
  'image/avif',
]);

export const ALLOWED_VIDEO_MIMES = new Set([
  'video/mp4',
  'video/webm',
  'video/quicktime',
]);

export const ALLOWED_FILE_MIMES = new Set([
  'application/pdf',
  'application/zip',
  'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
  'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
  'application/vnd.openxmlformats-officedocument.presentationml.presentation',
  'text/plain',
  'text/csv',
  'application/json',
]);

export const ALL_ALLOWED_MIMES = new Set([
  ...ALLOWED_IMAGE_MIMES,
  ...ALLOWED_VIDEO_MIMES,
  ...ALLOWED_FILE_MIMES,
]);

export function classifyMime(mimeType: string): MediaCategory | null {
  const normalized = mimeType.toLowerCase().trim();
  if (ALLOWED_IMAGE_MIMES.has(normalized)) return 'image';
  if (ALLOWED_VIDEO_MIMES.has(normalized)) return 'video';
  if (ALLOWED_FILE_MIMES.has(normalized)) return 'file';
  return null;
}

/**
 * Only verified raster images and videos may be rendered inline on the isolated R2 origin.
 * PDFs, office documents, text, archives, and anything else are forced as attachments.
 */
export function isSafeInlineMime(verifiedMime: string): boolean {
  return ALLOWED_IMAGE_MIMES.has(verifiedMime) || ALLOWED_VIDEO_MIMES.has(verifiedMime);
}

function startsWithBytes(buf: Uint8Array, prefix: number[], offset = 0): boolean {
  if (buf.length < offset + prefix.length) return false;
  for (let i = 0; i < prefix.length; i++) {
    if (buf[offset + i] !== prefix[i]) return false;
  }
  return true;
}

function asciiAt(buf: Uint8Array, offset: number, length: number): string {
  if (buf.length < offset + length) return '';
  let out = '';
  for (let i = 0; i < length; i++) {
    out += String.fromCharCode(buf[offset + i]!);
  }
  return out;
}

function isDangerousBinary(buf: Uint8Array): boolean {
  // ELF executable
  if (startsWithBytes(buf, [0x7f, 0x45, 0x4c, 0x46])) return true;
  // Windows PE / MZ executable
  if (startsWithBytes(buf, [0x4d, 0x5a])) return true;
  // Mach-O / Java class / Fat binary
  if (
    startsWithBytes(buf, [0xfe, 0xed, 0xfa, 0xce]) ||
    startsWithBytes(buf, [0xce, 0xfa, 0xed, 0xfe]) ||
    startsWithBytes(buf, [0xfe, 0xed, 0xfa, 0xcf]) ||
    startsWithBytes(buf, [0xcf, 0xfa, 0xed, 0xfe]) ||
    startsWithBytes(buf, [0xca, 0xfe, 0xba, 0xbe])
  ) {
    return true;
  }
  // WebAssembly module
  if (startsWithBytes(buf, [0x00, 0x61, 0x73, 0x6d])) return true;
  // Shebang script (#!)
  if (startsWithBytes(buf, [0x23, 0x21])) return true;
  return false;
}

function containsActiveMarkupPrefix(buf: Uint8Array): boolean {
  const sample = new TextDecoder('utf-8', { fatal: false })
    .decode(buf.subarray(0, Math.min(buf.length, 1024)))
    .replace(/^\uFEFF/, '')
    .trimStart()
    .toLowerCase();

  return (
    sample.startsWith('<!doctype html') ||
    sample.startsWith('<html') ||
    sample.startsWith('<svg') ||
    sample.startsWith('<?xml') ||
    sample.startsWith('<script') ||
    sample.startsWith('<iframe') ||
    sample.includes('<script') ||
    sample.includes('<svg')
  );
}

export interface MagicByteVerification {
  valid: boolean;
  verifiedMime?: string;
  reason?: string;
}

/**
 * Inspects leading file bytes read from R2 to verify real content matches the declared MIME.
 * Kills extension/MIME spoofing, disguised SVG/HTML XSS uploads, and disguised executables.
 */
export function verifyFileMagicBytes(
  bytes: Uint8Array,
  declaredMime: string
): MagicByteVerification {
  const declared = declaredMime.toLowerCase().trim();
  if (!ALL_ALLOWED_MIMES.has(declared)) {
    return { valid: false, reason: 'Declared MIME type is not allowlisted' };
  }

  if (bytes.length === 0) {
    return { valid: false, reason: 'Empty file payload' };
  }

  if (isDangerousBinary(bytes)) {
    return { valid: false, reason: 'Executable or script binary signature rejected' };
  }

  // Sniff known binary signatures
  let detected: string | null = null;

  if (startsWithBytes(bytes, [0xff, 0xd8, 0xff])) {
    detected = 'image/jpeg';
  } else if (startsWithBytes(bytes, [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])) {
    detected = 'image/png';
  } else if (
    startsWithBytes(bytes, [0x47, 0x49, 0x46, 0x38, 0x37, 0x61]) ||
    startsWithBytes(bytes, [0x47, 0x49, 0x46, 0x38, 0x39, 0x61])
  ) {
    detected = 'image/gif';
  } else if (
    startsWithBytes(bytes, [0x52, 0x49, 0x46, 0x46]) &&
    asciiAt(bytes, 8, 4) === 'WEBP'
  ) {
    detected = 'image/webp';
  } else if (asciiAt(bytes, 4, 4) === 'ftyp') {
    const majorBrand = asciiAt(bytes, 8, 4);
    if (majorBrand === 'avif' || majorBrand === 'avis') {
      detected = 'image/avif';
    } else if (majorBrand === 'qt  ') {
      detected = 'video/quicktime';
    } else {
      detected = 'video/mp4';
    }
  } else if (startsWithBytes(bytes, [0x1a, 0x45, 0xdf, 0xa3])) {
    detected = 'video/webm';
  } else if (startsWithBytes(bytes, [0x25, 0x50, 0x44, 0x46, 0x2d])) {
    detected = 'application/pdf';
  } else if (
    startsWithBytes(bytes, [0x50, 0x4b, 0x03, 0x04]) ||
    startsWithBytes(bytes, [0x50, 0x4b, 0x05, 0x06])
  ) {
    detected = 'application/zip';
  }

  // Active web markup (SVG/HTML/XML) must never pass as an image, video, or plain text
  if (!detected && containsActiveMarkupPrefix(bytes)) {
    return { valid: false, reason: 'Active HTML/SVG/XML markup is not allowed' };
  }

  // Exact match or safe family match
  if (ALLOWED_IMAGE_MIMES.has(declared)) {
    if (detected !== declared) {
      return {
        valid: false,
        reason: `Image signature mismatch: declared ${declared}, detected ${detected ?? 'unknown'}`,
      };
    }
    return { valid: true, verifiedMime: detected };
  }

  if (ALLOWED_VIDEO_MIMES.has(declared)) {
    // Allow mp4/quicktime ISO-BMFF interchange if container matches video family
    const isoMatch =
      (declared === 'video/mp4' && (detected === 'video/mp4' || detected === 'video/quicktime')) ||
      (declared === 'video/quicktime' && (detected === 'video/quicktime' || detected === 'video/mp4'));
    if (detected !== declared && !isoMatch) {
      return {
        valid: false,
        reason: `Video signature mismatch: declared ${declared}, detected ${detected ?? 'unknown'}`,
      };
    }
    return { valid: true, verifiedMime: detected ?? declared };
  }

  // Generic documents
  if (declared === 'application/pdf') {
    if (detected !== 'application/pdf') {
      return { valid: false, reason: 'PDF header signature missing' };
    }
    return { valid: true, verifiedMime: 'application/pdf' };
  }

  // ZIP and OOXML (DOCX/XLSX/PPTX are ZIP containers)
  const zipBasedMimes = new Set([
    'application/zip',
    'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
    'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
    'application/vnd.openxmlformats-officedocument.presentationml.presentation',
  ]);
  if (zipBasedMimes.has(declared)) {
    if (detected !== 'application/zip') {
      return { valid: false, reason: 'ZIP/Office container signature missing' };
    }
    return { valid: true, verifiedMime: declared };
  }

  // Plain UTF-8 text / CSV / JSON (must not contain NUL bytes or active HTML/SVG markup)
  if (declared === 'text/plain' || declared === 'text/csv' || declared === 'application/json') {
    if (detected) {
      return { valid: false, reason: `Binary payload (${detected}) disguised as ${declared}` };
    }
    for (let i = 0; i < bytes.length; i++) {
      if (bytes[i] === 0x00) {
        return { valid: false, reason: 'Binary NUL byte found in text payload' };
      }
    }
    if (containsActiveMarkupPrefix(bytes)) {
      return { valid: false, reason: 'Active HTML/SVG markup rejected inside text payload' };
    }
    return { valid: true, verifiedMime: declared };
  }

  return { valid: false, reason: 'Unsupported file content' };
}

/**
 * Sanitizes client display filenames (used ONLY for DB display & Content-Disposition, NEVER for R2 keys).
 */
export function sanitizeFileName(rawName: string): string {
  const base = rawName
    .replace(/[\r\n\0]/g, '')
    .replace(/[\\/]+/g, '_')
    .replace(/\.\.+/g, '.')
    .replace(/["<>|:*?]/g, '_')
    .trim();

  if (!base || base === '.') return 'untitled';
  return base.slice(0, 200);
}

const SAFE_UID_PATTERN = /^[a-zA-Z0-9_-]{1,128}$/;
const UUID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/**
 * Constructs a strictly isolated, traversal-proof R2 object key.
 * Client filenames are NEVER incorporated into storage keys.
 */
export function buildR2Key(
  userId: string,
  mediaId: string,
  kind: 'original' | 'thumb' = 'original'
): string {
  if (!SAFE_UID_PATTERN.test(userId)) {
    throw new Error('Invalid userId format for R2 key');
  }
  if (!UUID_PATTERN.test(mediaId)) {
    throw new Error('Invalid mediaId UUID format for R2 key');
  }
  return kind === 'thumb'
    ? `thumbs/${userId}/${mediaId}.webp`
    : `users/${userId}/${mediaId}`;
}
