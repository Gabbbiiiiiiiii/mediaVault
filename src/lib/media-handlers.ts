import type { NextRequest, NextResponse } from 'next/server';
import type { MediaItem } from '@/db/schema';
import { AuthError, requireAuth, type TokenVerifier } from './auth';
import { apiError, getTrustedClientIp, privateJson } from './http';
import {
  buildR2Key,
  classifyMime,
  isSafeInlineMime,
  sanitizeFileName,
  verifyFileMagicBytes,
} from './magic-bytes';
import {
  createMediaRepo,
  QuotaExceededError,
  UploadIdConflictError,
  type MediaRepository,
} from './media-repo';
import { getR2Storage, type R2Storage } from './r2';
import {
  checkRateLimit,
  rateLimitHeaders,
  type RateLimitResult,
  type RateLimitTier,
} from './rate-limit';
import {
  completeUploadSchema,
  listMediaQuerySchema,
  mediaIdParamSchema,
  mutateBatchSchema,
  mutateSingleSchema,
  uploadUrlRequestSchema,
  type MediaAction,
} from './validation';
import { triggerThumbnailJob } from './worker-client';

export interface HandlerDeps {
  verifyToken?: TokenVerifier;
  rateLimiter?: (tier: RateLimitTier, key: string) => Promise<RateLimitResult>;
  repo?: MediaRepository;
  r2?: R2Storage;
  triggerThumbnail?: typeof triggerThumbnailJob;
}

function resolveStorageDeps(overrides?: HandlerDeps) {
  return {
    repo: overrides?.repo ?? createMediaRepo(),
    r2: overrides?.r2 ?? getR2Storage(),
    triggerThumbnail: overrides?.triggerThumbnail ?? triggerThumbnailJob,
  };
}

export interface PublicMediaItem {
  id: string;
  originalName: string;
  mimeType: string;
  category: MediaItem['category'];
  fileSize: number;
  width: number | null;
  height: number | null;
  durationMs: number | null;
  status: MediaItem['status'];
  deletedAt: string | null;
  createdAt: string;
  updatedAt: string;
  hasThumbnail: boolean;
  thumbnailUrl?: string | null;
}

/**
 * Strips internal storage keys (r2Key, thumbR2Key) and userId from client JSON responses.
 */
export function serializeMediaItem(
  item: MediaItem,
  thumbnailUrl?: string | null
): PublicMediaItem {
  return {
    id: item.id,
    originalName: item.originalName,
    mimeType: item.verifiedMime ?? item.mimeType,
    category: item.category,
    fileSize: item.fileSize,
    width: item.width,
    height: item.height,
    durationMs: item.durationMs,
    status: item.status,
    deletedAt: item.deletedAt ? item.deletedAt.toISOString() : null,
    createdAt: item.createdAt.toISOString(),
    updatedAt: item.updatedAt.toISOString(),
    hasThumbnail: Boolean(item.thumbR2Key),
    ...(thumbnailUrl !== undefined ? { thumbnailUrl } : {}),
  };
}

type AuthGateResult =
  | { ok: false; error: NextResponse }
  | { ok: true; user: { uid: string; email: string | null }; rl: RateLimitResult };

/**
 * Enforces pre-auth IP throttling, verified non-revoked authentication, per-UID rate limiting,
 * and strict User-Vault-only role isolation (blocks admin accounts with 403) BEFORE touching DB/R2.
 */
async function authenticateAndLimit(
  req: NextRequest,
  tier: RateLimitTier,
  overrides?: Pick<HandlerDeps, 'verifyToken' | 'rateLimiter'>
): Promise<AuthGateResult> {
  const rateLimiter = overrides?.rateLimiter ?? checkRateLimit;
  const ip = getTrustedClientIp(req);
  if (ip !== 'unknown' || process.env.NODE_ENV === 'production') {
    const preRl = await rateLimiter('userPreAuth', `ip:${ip}`);
    if (!preRl.allowed) {
      return {
        ok: false,
        error: apiError(
          429,
          'RATE_LIMITED',
          'Too many requests. Please slow down and try again.',
          rateLimitHeaders(preRl)
        ),
      };
    }
  }

  const user = await requireAuth(req, overrides?.verifyToken);
  const rl = await rateLimiter(tier, user.uid);
  if (!rl.allowed) {
    return {
      ok: false,
      error: apiError(
        429,
        'RATE_LIMITED',
        'Too many requests. Please slow down and try again.',
        rateLimitHeaders(rl)
      ),
    };
  }

  if (user.isAdmin === true) {
    throw new AuthError(
      'Administrator accounts are restricted to the Admin Portal and cannot access the User Vault.',
      403,
      'ADMIN_ACCOUNT_RESTRICTED'
    );
  }

  return { ok: true, user, rl };
}

function handleUnexpectedError(err: unknown) {
  if (err instanceof AuthError) {
    return apiError(err.status, err.code, err.message);
  }
  if (err instanceof QuotaExceededError) {
    return apiError(
      413,
      'QUOTA_EXCEEDED',
      'Your storage quota is full. Delete files from Trash to free up space.'
    );
  }
  if (err instanceof UploadIdConflictError) {
    return apiError(409, 'UPLOAD_ID_CONFLICT', err.message);
  }
  // Never expose stack traces, SQL errors, or internal infrastructure details
  console.error('[MediaVault API Error]', err instanceof Error ? err.message : 'Unknown error');
  return apiError(500, 'INTERNAL_ERROR', 'Something went wrong');
}

async function readJsonBody(req: NextRequest): Promise<{ ok: true; data: unknown } | { ok: false }> {
  try {
    const data = await req.json();
    return { ok: true, data };
  } catch {
    return { ok: false };
  }
}

export async function handleUploadUrl(
  req: NextRequest,
  overrides?: HandlerDeps
): Promise<NextResponse> {
  try {
    const gate = await authenticateAndLimit(req, 'uploadUrl', overrides);
    if (!gate.ok) return gate.error;

    const bodyRes = await readJsonBody(req);
    if (!bodyRes.ok) {
      return apiError(400, 'INVALID_JSON', 'Request body must be valid JSON');
    }

    const parsed = uploadUrlRequestSchema.safeParse(bodyRes.data);
    if (!parsed.success) {
      return apiError(422, 'VALIDATION_ERROR', parsed.error.issues[0]?.message ?? 'Invalid upload parameters');
    }

    const { mediaId, fileName, mimeType, fileSize, width, height, durationMs, thumbSize } =
      parsed.data;
    const category = classifyMime(mimeType);
    if (!category) {
      return apiError(422, 'UNSUPPORTED_MEDIA_TYPE', 'File type is not allowed');
    }

    const deps = resolveStorageDeps(overrides);

    const safeDisplayName = sanitizeFileName(fileName);
    const pending = await deps.repo.reserveUpload(gate.user.uid, {
      mediaId,
      originalName: safeDisplayName,
      mimeType,
      category,
      fileSize,
      width,
      height,
      durationMs,
      hasClientThumb: Boolean(thumbSize),
    });

    // Idempotent recovery: if an offline retry references an upload that already completed on the server
    if (pending.status !== 'pending') {
      const verifiedMime = pending.verifiedMime ?? pending.mimeType;
      let thumbnailUrl: string | null = null;
      if (pending.thumbR2Key) {
        thumbnailUrl = await deps.r2.createPresignedGetUrl({
          key: pending.thumbR2Key,
          fileName: `${pending.id}.webp`,
          verifiedMime: 'image/webp',
          forceAttachment: false,
          expiresIn: 600,
        });
      } else if (pending.category === 'image' && isSafeInlineMime(verifiedMime)) {
        thumbnailUrl = await deps.r2.createPresignedGetUrl({
          key: pending.r2Key,
          fileName: pending.originalName,
          verifiedMime,
          forceAttachment: false,
          expiresIn: 600,
        });
      }
      return privateJson({
        alreadyCompleted: true,
        mediaId: pending.id,
        item: serializeMediaItem(pending, thumbnailUrl),
      });
    }

    const [uploadUrl, thumbUploadUrl] = await Promise.all([
      deps.r2.createPresignedPutUrl({
        key: pending.r2Key,
        contentType: mimeType,
        contentLength: fileSize,
        expiresIn: 300,
      }),
      thumbSize && pending.thumbR2Key
        ? deps.r2.createPresignedPutUrl({
            key: pending.thumbR2Key,
            contentType: 'image/webp',
            contentLength: thumbSize,
            expiresIn: 300,
          })
        : Promise.resolve<string | null>(null),
    ]);

    return privateJson(
      {
        mediaId: pending.id,
        uploadUrl,
        thumbUploadUrl,
        expiresInSeconds: 300,
      },
      { status: 201 }
    );
  } catch (err) {
    return handleUnexpectedError(err);
  }
}

export async function handleCompleteUpload(
  req: NextRequest,
  overrides?: HandlerDeps
): Promise<NextResponse> {
  try {
    const gate = await authenticateAndLimit(req, 'complete', overrides);
    if (!gate.ok) return gate.error;

    const bodyRes = await readJsonBody(req);
    if (!bodyRes.ok) {
      return apiError(400, 'INVALID_JSON', 'Request body must be valid JSON');
    }

    const parsed = completeUploadSchema.safeParse(bodyRes.data);
    if (!parsed.success) {
      return apiError(422, 'VALIDATION_ERROR', 'Invalid completion payload');
    }

    const deps = resolveStorageDeps(overrides);

    const item = await deps.repo.getOwnedMedia(gate.user.uid, parsed.data.mediaId);
    if (!item || item.status !== 'pending') {
      return apiError(404, 'NOT_FOUND', 'Pending upload not found');
    }

    // Helper: uses single-request ranged GET + Content-Range when available (1 R2 RTT instead of 2)
    const inspectR2Object = async (
      key: string,
      maxBytes: number
    ): Promise<{ contentLength: number; bytes: Uint8Array } | null> => {
      if (deps.r2.readObjectHeadWithSize) {
        return deps.r2.readObjectHeadWithSize(key, maxBytes);
      }
      const head = await deps.r2.headObject(key);
      if (!head) return null;
      if (head.contentLength <= 0) {
        return { contentLength: head.contentLength, bytes: new Uint8Array() };
      }
      const bytes = await deps.r2.readObjectHeadBytes(key, maxBytes);
      return { contentLength: head.contentLength, bytes };
    };

    // 1 & 2. Verify main file AND optional client thumbnail in parallel (1 round-trip instead of 4!)
    const shouldCheckThumb = Boolean(parsed.data.uploadedThumb && item.thumbR2Key);
    const [mainObj, thumbObj] = await Promise.all([
      inspectR2Object(item.r2Key, 4096),
      shouldCheckThumb && item.thumbR2Key
        ? inspectR2Object(item.thumbR2Key, 2048).catch(() => null)
        : Promise.resolve(null),
    ]);

    // Confirm main object landed in R2 and exact size matches reserved quota
    if (!mainObj || mainObj.contentLength <= 0 || mainObj.contentLength !== item.fileSize) {
      const toDelete = [item.r2Key, ...(item.thumbR2Key ? [item.thumbR2Key] : [])];
      await deps.r2.deleteObjects(toDelete).catch(() => undefined);
      await deps.repo.abortPendingUpload(gate.user.uid, item.id);
      return apiError(
        422,
        'UPLOAD_INTEGRITY_ERROR',
        'Uploaded file is missing or its size does not match the reserved upload.'
      );
    }

    // Inspect actual leading magic bytes from R2 (never trust extension or declared Content-Type)
    const magic = verifyFileMagicBytes(mainObj.bytes, item.mimeType);
    if (!magic.valid || !magic.verifiedMime) {
      const toDelete = [item.r2Key, ...(item.thumbR2Key ? [item.thumbR2Key] : [])];
      await deps.r2.deleteObjects(toDelete).catch(() => undefined);
      await deps.repo.abortPendingUpload(gate.user.uid, item.id);
      return apiError(
        422,
        'INVALID_FILE_CONTENT',
        'Uploaded content failed binary type verification and was rejected.'
      );
    }

    // 3. Validate optional client-generated WebP thumbnail bytes
    let verifiedThumbKey: string | null = null;
    if (shouldCheckThumb && item.thumbR2Key && thumbObj) {
      if (thumbObj.contentLength > 0 && thumbObj.contentLength <= 2_097_152) {
        const thumbMagic = verifyFileMagicBytes(thumbObj.bytes, 'image/webp');
        if (thumbMagic.valid) {
          verifiedThumbKey = item.thumbR2Key;
        } else {
          await deps.r2.deleteObjects([item.thumbR2Key]).catch(() => undefined);
        }
      } else {
        await deps.r2.deleteObjects([item.thumbR2Key]).catch(() => undefined);
      }
    }

    const activated = await deps.repo.activateUpload(
      gate.user.uid,
      item.id,
      magic.verifiedMime,
      verifiedThumbKey
    );
    if (!activated) {
      return apiError(409, 'ALREADY_PROCESSED', 'Upload was already completed or cancelled');
    }

    // 4. Fire non-blocking Cloudflare Worker thumbnail job for images or video thumb re-encoding
    if (activated.category === 'image' || (activated.category === 'video' && verifiedThumbKey)) {
      const targetThumbKey = verifiedThumbKey ?? buildR2Key(gate.user.uid, activated.id, 'thumb');
      void deps.triggerThumbnail({
        mediaId: activated.id,
        userId: gate.user.uid,
        r2Key: activated.r2Key,
        thumbR2Key: targetThumbKey,
        category: activated.category,
      });
    }

    // 5. Mint immediate thumbnailUrl so the client can prepend the uploaded item without a full grid refetch
    let thumbnailUrl: string | null = null;
    if (activated.thumbR2Key) {
      thumbnailUrl = await deps.r2.createPresignedGetUrl({
        key: activated.thumbR2Key,
        fileName: `${activated.id}.webp`,
        verifiedMime: 'image/webp',
        forceAttachment: false,
        expiresIn: 600,
      });
    } else if (activated.category === 'image' && isSafeInlineMime(magic.verifiedMime)) {
      thumbnailUrl = await deps.r2.createPresignedGetUrl({
        key: activated.r2Key,
        fileName: activated.originalName,
        verifiedMime: magic.verifiedMime,
        forceAttachment: false,
        expiresIn: 600,
      });
    }

    return privateJson({ item: serializeMediaItem(activated, thumbnailUrl) });
  } catch (err) {
    return handleUnexpectedError(err);
  }
}

export async function handleListMedia(
  req: NextRequest,
  overrides?: HandlerDeps
): Promise<NextResponse> {
  try {
    const gate = await authenticateAndLimit(req, 'list', overrides);
    if (!gate.ok) return gate.error;

    const search = req.nextUrl.searchParams;
    const parsed = listMediaQuerySchema.safeParse({
      status: search.get('status') ?? undefined,
      category: search.get('category') ?? undefined,
      sort: search.get('sort') ?? undefined,
      cursor: search.get('cursor') ?? undefined,
      limit: search.get('limit') ?? undefined,
    });
    if (!parsed.success) {
      return apiError(422, 'VALIDATION_ERROR', 'Invalid query parameters');
    }

    const deps = resolveStorageDeps(overrides);

    const { items, nextCursor } = await deps.repo.listMedia(gate.user.uid, parsed.data);

    // Mint short-lived thumbnail GET URLs (falling back to original only for verified raster images)
    const serialized = await Promise.all(
      items.map(async (item) => {
        const mime = item.verifiedMime ?? item.mimeType;
        let thumbUrl: string | null = null;
        if (item.thumbR2Key) {
          thumbUrl = await deps.r2.createPresignedGetUrl({
            key: item.thumbR2Key,
            fileName: `${item.id}.webp`,
            verifiedMime: 'image/webp',
            forceAttachment: false,
            expiresIn: 600,
          });
        } else if (item.category === 'image' && isSafeInlineMime(mime)) {
          thumbUrl = await deps.r2.createPresignedGetUrl({
            key: item.r2Key,
            fileName: item.originalName,
            verifiedMime: mime,
            forceAttachment: false,
            expiresIn: 600,
          });
        }
        return serializeMediaItem(item, thumbUrl);
      })
    );

    return privateJson({ items: serialized, nextCursor });
  } catch (err) {
    return handleUnexpectedError(err);
  }
}

export async function handleGetMediaUrl(
  req: NextRequest,
  rawMediaId: string,
  overrides?: HandlerDeps
): Promise<NextResponse> {
  try {
    const gate = await authenticateAndLimit(req, 'previewUrl', overrides);
    if (!gate.ok) return gate.error;

    const idParsed = mediaIdParamSchema.safeParse(rawMediaId);
    if (!idParsed.success) {
      return apiError(422, 'INVALID_ID', 'Invalid media identifier');
    }

    const deps = resolveStorageDeps(overrides);

    const item = await deps.repo.getOwnedMedia(gate.user.uid, idParsed.data);
    if (!item || item.status === 'pending') {
      return apiError(404, 'NOT_FOUND', 'Media item not found');
    }

    const verifiedMime = item.verifiedMime ?? item.mimeType;
    const wantsDownload = req.nextUrl.searchParams.get('download') === '1';
    const inlineAllowed = !wantsDownload && isSafeInlineMime(verifiedMime);

    const url = await deps.r2.createPresignedGetUrl({
      key: item.r2Key,
      fileName: item.originalName,
      verifiedMime,
      forceAttachment: !inlineAllowed,
      expiresIn: 600,
    });

    return privateJson({
      url,
      expiresInSeconds: 600,
      disposition: inlineAllowed ? 'inline' : 'attachment',
      mimeType: verifiedMime,
    });
  } catch (err) {
    return handleUnexpectedError(err);
  }
}

async function executeMediaAction(
  userId: string,
  ids: string[],
  action: MediaAction,
  deps: ReturnType<typeof resolveStorageDeps>
) {
  if (action === 'permanent_delete') {
    // Only permanently delete items owned by userId that are already in Trash (status = 'deleted')
    const trashItems = await deps.repo.getTrashItemsForPermanentDelete(userId, ids);
    if (trashItems.length === 0) {
      return { updatedCount: 0, items: [] as PublicMediaItem[] };
    }

    const r2Keys = trashItems.flatMap((it) =>
      it.thumbR2Key ? [it.r2Key, it.thumbR2Key] : [it.r2Key]
    );
    // Delete actual objects from R2 first so DB rows are never dropped with orphaned R2 objects
    await deps.r2.deleteObjects(r2Keys);

    const ownedTrashIds = trashItems.map((it) => it.id);
    const deletedCount = await deps.repo.finalizePermanentDelete(userId, ownedTrashIds);
    return { updatedCount: deletedCount, items: [] as PublicMediaItem[] };
  }

  const updated = await deps.repo.applyActionBatch(userId, ids, action);
  return {
    updatedCount: updated.length,
    items: updated.map((it) => serializeMediaItem(it)),
  };
}

export async function handleMutateSingle(
  req: NextRequest,
  rawMediaId: string,
  overrides?: HandlerDeps
): Promise<NextResponse> {
  try {
    const gate = await authenticateAndLimit(req, 'mutate', overrides);
    if (!gate.ok) return gate.error;

    const idParsed = mediaIdParamSchema.safeParse(rawMediaId);
    if (!idParsed.success) {
      return apiError(422, 'INVALID_ID', 'Invalid media identifier');
    }

    const bodyRes = await readJsonBody(req);
    if (!bodyRes.ok) {
      return apiError(400, 'INVALID_JSON', 'Request body must be valid JSON');
    }

    const parsed = mutateSingleSchema.safeParse(bodyRes.data);
    if (!parsed.success) {
      return apiError(422, 'VALIDATION_ERROR', 'Invalid media action');
    }

    const deps = resolveStorageDeps(overrides);

    const result = await executeMediaAction(gate.user.uid, [idParsed.data], parsed.data.action, deps);
    if (result.updatedCount === 0) {
      return apiError(404, 'NOT_FOUND', 'Media item not found or state transition not permitted');
    }

    return privateJson({
      action: parsed.data.action,
      updatedCount: result.updatedCount,
      item: result.items[0] ?? null,
    });
  } catch (err) {
    return handleUnexpectedError(err);
  }
}

export async function handleMutateBatch(
  req: NextRequest,
  overrides?: HandlerDeps
): Promise<NextResponse> {
  try {
    const gate = await authenticateAndLimit(req, 'mutate', overrides);
    if (!gate.ok) return gate.error;

    const bodyRes = await readJsonBody(req);
    if (!bodyRes.ok) {
      return apiError(400, 'INVALID_JSON', 'Request body must be valid JSON');
    }

    const parsed = mutateBatchSchema.safeParse(bodyRes.data);
    if (!parsed.success) {
      return apiError(422, 'VALIDATION_ERROR', 'Invalid batch payload');
    }

    const deps = resolveStorageDeps(overrides);

    const uniqueIds = Array.from(new Set(parsed.data.ids));
    const result = await executeMediaAction(gate.user.uid, uniqueIds, parsed.data.action, deps);

    return privateJson({
      action: parsed.data.action,
      updatedCount: result.updatedCount,
      items: result.items,
    });
  } catch (err) {
    return handleUnexpectedError(err);
  }
}

export async function handleAbortPendingUpload(
  req: NextRequest,
  rawMediaId: string,
  overrides?: HandlerDeps
): Promise<NextResponse> {
  try {
    const gate = await authenticateAndLimit(req, 'mutate', overrides);
    if (!gate.ok) return gate.error;

    const idParsed = mediaIdParamSchema.safeParse(rawMediaId);
    if (!idParsed.success) {
      return apiError(422, 'INVALID_ID', 'Invalid media identifier');
    }

    const deps = resolveStorageDeps(overrides);
    // Atomically remove ONLY if still `pending` BEFORE deleting R2 objects so a concurrent
    // `/api/media/complete` promotion to `active` can never have its R2 objects destroyed.
    const aborted = await deps.repo.abortPendingUpload(gate.user.uid, idParsed.data);
    if (!aborted) {
      return apiError(404, 'NOT_FOUND', 'Pending upload not found');
    }

    const r2Keys = aborted.thumbR2Key ? [aborted.r2Key, aborted.thumbR2Key] : [aborted.r2Key];
    await deps.r2.deleteObjects(r2Keys).catch((r2Err) => {
      console.error(
        '[MediaVault] Failed to delete aborted pending R2 object(s):',
        r2Err instanceof Error ? r2Err.message : 'Unknown error'
      );
    });

    return privateJson({ aborted: true, mediaId: aborted.id });
  } catch (err) {
    return handleUnexpectedError(err);
  }
}

export async function handleGetQuota(
  req: NextRequest,
  overrides?: HandlerDeps
): Promise<NextResponse> {
  try {
    const gate = await authenticateAndLimit(req, 'list', overrides);
    if (!gate.ok) return gate.error;

    const deps = resolveStorageDeps(overrides);
    const quota = await deps.repo.getQuotaSummary(gate.user.uid);
    return privateJson(quota);
  } catch (err) {
    return handleUnexpectedError(err);
  }
}
