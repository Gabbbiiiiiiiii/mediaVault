import crypto from 'node:crypto';
import { NextRequest } from 'next/server';
import { beforeEach, describe, expect, it } from 'vitest';
import type { MediaItem } from '@/db/schema';
import { AuthError, type TokenVerifier } from '../auth';
import { buildR2Key } from '../magic-bytes';
import {
  handleCompleteUpload,
  handleGetMediaUrl,
  handleGetQuota,
  handleListMedia,
  handleMutateBatch,
  handleMutateSingle,
  handleUploadUrl,
  type HandlerDeps,
} from '../media-handlers';
import { QuotaExceededError, type MediaRepository } from '../media-repo';
import type { R2Storage } from '../r2';
import { checkRateLimit, resetDevRateLimits } from '../rate-limit';
import { decodeCursor, encodeCursor } from '../validation';

const JPEG_BYTES = new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46]);
const WEBP_BYTES = new Uint8Array([
  0x52, 0x49, 0x46, 0x46, 0x10, 0x00, 0x00, 0x00, 0x57, 0x45, 0x42, 0x50, 0x56, 0x50, 0x38, 0x20,
]);
const PDF_BYTES = new TextEncoder().encode('%PDF-1.7\n1 0 obj\n<<>>\nendobj');
const SVG_SPOOF_BYTES = new TextEncoder().encode('<svg onload="alert(1)"></svg>');

const TOKEN_A = 'aaaaaaaaaaaaaaaaaaaa.bbbbbbbbbbbbbbbbbbbb.cccccccccccccccccccc';
const TOKEN_B = 'dddddddddddddddddddd.eeeeeeeeeeeeeeeeeeee.ffffffffffffffffffff';

const mockVerifyToken: TokenVerifier = async (token) => {
  if (token === TOKEN_A) return { uid: 'user_alice', email: 'alice@example.com' };
  if (token === TOKEN_B) return { uid: 'user_bob', email: 'bob@example.com' };
  throw new AuthError('Invalid token');
};

function createInMemoryHarness(quotaBytes = 10_000) {
  const rows = new Map<string, MediaItem>();
  const usedByUser = new Map<string, number>();
  const r2Objects = new Map<string, { bytes: Uint8Array; contentType: string }>();
  const deletedR2Keys: string[] = [];
  let timeTick = Date.now();

  const repo: MediaRepository = {
    async reserveUpload(userId, input) {
      const used = usedByUser.get(userId) ?? 0;
      if (used + input.fileSize > quotaBytes) {
        throw new QuotaExceededError(used, quotaBytes);
      }
      usedByUser.set(userId, used + input.fileSize);
      const id = crypto.randomUUID();
      timeTick += 1000;
      const now = new Date(timeTick);
      const row: MediaItem = {
        id,
        userId,
        r2Key: buildR2Key(userId, id, 'original'),
        thumbR2Key: input.hasClientThumb ? buildR2Key(userId, id, 'thumb') : null,
        originalName: input.originalName,
        mimeType: input.mimeType,
        verifiedMime: null,
        category: input.category,
        fileSize: input.fileSize,
        width: input.width ?? null,
        height: input.height ?? null,
        durationMs: input.durationMs ?? null,
        status: 'pending',
        deletedAt: null,
        createdAt: now,
        updatedAt: now,
      };
      rows.set(id, row);
      return row;
    },

    async getOwnedMedia(userId, mediaId) {
      const row = rows.get(mediaId);
      if (!row || row.userId !== userId) return null;
      return row;
    },

    async activateUpload(userId, mediaId, verifiedMime, thumbR2Key) {
      const row = rows.get(mediaId);
      if (!row || row.userId !== userId || row.status !== 'pending') return null;
      const updated: MediaItem = {
        ...row,
        status: 'active',
        verifiedMime,
        thumbR2Key,
        updatedAt: new Date(),
      };
      rows.set(mediaId, updated);
      return updated;
    },

    async abortPendingUpload(userId, mediaId) {
      const row = rows.get(mediaId);
      if (!row || row.userId !== userId || row.status !== 'pending') return null;
      rows.delete(mediaId);
      usedByUser.set(userId, Math.max(0, (usedByUser.get(userId) ?? 0) - row.fileSize));
      return row;
    },

    async listMedia(userId, input) {
      let filtered = Array.from(rows.values()).filter(
        (r) => r.userId === userId && r.status === input.status
      );
      if (input.category) {
        filtered = filtered.filter((r) => r.category === input.category);
      }

      filtered.sort((a, b) => {
        if (input.sort === 'largest') {
          return b.fileSize - a.fileSize || b.id.localeCompare(a.id);
        }
        return b.createdAt.getTime() - a.createdAt.getTime() || b.id.localeCompare(a.id);
      });

      if (input.cursor) {
        const dec = decodeCursor(input.cursor, input.sort);
        if (dec) {
          filtered = filtered.filter((r) => {
            if (dec.sort === 'newest') {
              const t = new Date(dec.createdAt).getTime();
              return (
                r.createdAt.getTime() < t ||
                (r.createdAt.getTime() === t && r.id.localeCompare(dec.id) < 0)
              );
            }
            return r.fileSize < dec.fileSize || (r.fileSize === dec.fileSize && r.id.localeCompare(dec.id) < 0);
          });
        }
      }

      const hasMore = filtered.length > input.limit;
      const page = hasMore ? filtered.slice(0, input.limit) : filtered;
      const last = page[page.length - 1];
      const nextCursor =
        hasMore && last
          ? input.sort === 'largest'
            ? encodeCursor({ sort: 'largest', fileSize: last.fileSize, id: last.id })
            : encodeCursor({
                sort: 'newest',
                createdAt: last.createdAt.toISOString(),
                id: last.id,
              })
          : null;
      return { items: page, nextCursor };
    },

    async applyActionBatch(userId, ids, action) {
      const updated: MediaItem[] = [];
      for (const id of ids) {
        const row = rows.get(id);
        if (!row || row.userId !== userId) continue;
        if (action === 'archive' && row.status === 'active') {
          const next = { ...row, status: 'archived' as const, deletedAt: null };
          rows.set(id, next);
          updated.push(next);
        } else if (action === 'unarchive' && row.status === 'archived') {
          const next = { ...row, status: 'active' as const, deletedAt: null };
          rows.set(id, next);
          updated.push(next);
        } else if (action === 'restore' && (row.status === 'deleted' || row.status === 'archived')) {
          const next = { ...row, status: 'active' as const, deletedAt: null };
          rows.set(id, next);
          updated.push(next);
        } else if (action === 'trash' && (row.status === 'active' || row.status === 'archived')) {
          const next = { ...row, status: 'deleted' as const, deletedAt: new Date() };
          rows.set(id, next);
          updated.push(next);
        }
      }
      return updated;
    },

    async getTrashItemsForPermanentDelete(userId, ids) {
      return ids
        .map((id) => rows.get(id))
        .filter((r): r is MediaItem => Boolean(r && r.userId === userId && r.status === 'deleted'));
    },

    async finalizePermanentDelete(userId, ids) {
      let count = 0;
      let freed = 0;
      for (const id of ids) {
        const row = rows.get(id);
        if (row && row.userId === userId && row.status === 'deleted') {
          rows.delete(id);
          freed += row.fileSize;
          count += 1;
        }
      }
      usedByUser.set(userId, Math.max(0, (usedByUser.get(userId) ?? 0) - freed));
      return count;
    },

    async getQuotaSummary(userId) {
      const owned = Array.from(rows.values()).filter((r) => r.userId === userId);
      return {
        usedBytes: usedByUser.get(userId) ?? 0,
        quotaBytes,
        countsByStatus: {
          active: owned.filter((r) => r.status === 'active').length,
          archived: owned.filter((r) => r.status === 'archived').length,
          deleted: owned.filter((r) => r.status === 'deleted').length,
        },
        countsByCategory: {
          image: owned.filter((r) => r.status === 'active' && r.category === 'image').length,
          video: owned.filter((r) => r.status === 'active' && r.category === 'video').length,
          file: owned.filter((r) => r.status === 'active' && r.category === 'file').length,
        },
      };
    },
  };

  const r2: R2Storage = {
    async createPresignedPutUrl({ key }) {
      return `https://mock.r2.cloudflarestorage.com/put/${encodeURIComponent(key)}?sig=1`;
    },
    async createPresignedGetUrl({ key, forceAttachment }) {
      return `https://mock.r2.cloudflarestorage.com/get/${encodeURIComponent(key)}?att=${forceAttachment ? '1' : '0'}`;
    },
    async headObject(key) {
      const obj = r2Objects.get(key);
      if (!obj) return null;
      return { contentLength: obj.bytes.length, contentType: obj.contentType };
    },
    async readObjectHeadBytes(key, maxBytes = 4096) {
      const obj = r2Objects.get(key);
      return obj ? obj.bytes.subarray(0, maxBytes) : new Uint8Array();
    },
    async readObjectHeadWithSize(key, maxBytes = 4096) {
      const obj = r2Objects.get(key);
      if (!obj) return null;
      return { contentLength: obj.bytes.length, bytes: obj.bytes.subarray(0, maxBytes) };
    },
    async deleteObjects(keys) {
      for (const k of keys) {
        r2Objects.delete(k);
        deletedR2Keys.push(k);
      }
    },
  };

  const deps: HandlerDeps = {
    verifyToken: mockVerifyToken,
    rateLimiter: checkRateLimit,
    repo,
    r2,
    triggerThumbnail: async () => undefined,
  };

  async function uploadValidFile(
    token: string,
    fileName: string,
    mimeType: string,
    bytes: Uint8Array
  ): Promise<string> {
    const req1 = new NextRequest('http://localhost:3000/api/media/upload-url', {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${token}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ fileName, mimeType, fileSize: bytes.length }),
    });
    const res1 = await handleUploadUrl(req1, deps);
    expect(res1.status).toBe(201);
    const { mediaId } = (await res1.json()) as { mediaId: string };
    const row = rows.get(mediaId)!;
    r2Objects.set(row.r2Key, { bytes, contentType: mimeType });

    const req2 = new NextRequest('http://localhost:3000/api/media/complete', {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${token}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ mediaId }),
    });
    const res2 = await handleCompleteUpload(req2, deps);
    expect(res2.status).toBe(200);
    return mediaId;
  }

  return { deps, rows, r2Objects, deletedR2Keys, usedByUser, uploadValidFile };
}

describe('MediaVault API security controls', () => {
  beforeEach(() => {
    resetDevRateLimits();
  });

  it('rejects unauthenticated requests and sets Cache-Control: private, no-store', async () => {
    const { deps } = createInMemoryHarness();
    const req = new NextRequest('http://localhost:3000/api/media');
    const res = await handleListMedia(req, deps);
    expect(res.status).toBe(401);
    expect(res.headers.get('cache-control')).toContain('no-store');
    expect(res.headers.get('vary')).toBe('Authorization');
  });

  it('prevents cross-user BOLA/IDOR on single preview, single mutate, and batch mutate', async () => {
    const { deps, rows, uploadValidFile } = createInMemoryHarness();
    const aliceId = await uploadValidFile(TOKEN_A, 'secret.jpg', 'image/jpeg', JPEG_BYTES);
    const bobId = await uploadValidFile(TOKEN_B, 'bob.jpg', 'image/jpeg', JPEG_BYTES);

    // Bob attempts to fetch signed preview URL for Alice's photo
    const getRes = await handleGetMediaUrl(
      new NextRequest(`http://localhost:3000/api/media/${aliceId}/url`, {
        headers: { Authorization: `Bearer ${TOKEN_B}` },
      }),
      aliceId,
      deps
    );
    expect(getRes.status).toBe(404);
    expect(getRes.headers.get('cache-control')).toContain('no-store');

    // Bob attempts to trash Alice's photo directly
    const patchRes = await handleMutateSingle(
      new NextRequest(`http://localhost:3000/api/media/${aliceId}`, {
        method: 'PATCH',
        headers: { Authorization: `Bearer ${TOKEN_B}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'trash' }),
      }),
      aliceId,
      deps
    );
    expect(patchRes.status).toBe(404);
    expect(rows.get(aliceId)?.status).toBe('active');

    // Bob slips Alice's ID into a batch trash request alongside his own ID
    const batchRes = await handleMutateBatch(
      new NextRequest('http://localhost:3000/api/media/batch', {
        method: 'PATCH',
        headers: { Authorization: `Bearer ${TOKEN_B}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ ids: [aliceId, bobId], action: 'trash' }),
      }),
      deps
    );
    expect(batchRes.status).toBe(200);
    const body = (await batchRes.json()) as { updatedCount: number };
    expect(body.updatedCount).toBe(1);
    expect(rows.get(aliceId)?.status).toBe('active');
    expect(rows.get(bobId)?.status).toBe('deleted');
  });

  it('rejects spoofed SVG uploaded as JPEG, deletes R2 object, and refunds quota', async () => {
    const { deps, rows, r2Objects, deletedR2Keys, usedByUser } = createInMemoryHarness();

    const req1 = new NextRequest('http://localhost:3000/api/media/upload-url', {
      method: 'POST',
      headers: { Authorization: `Bearer ${TOKEN_A}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        fileName: 'avatar.jpg',
        mimeType: 'image/jpeg',
        fileSize: SVG_SPOOF_BYTES.length,
      }),
    });
    const res1 = await handleUploadUrl(req1, deps);
    expect(res1.status).toBe(201);
    const { mediaId } = (await res1.json()) as { mediaId: string };
    const r2Key = rows.get(mediaId)!.r2Key;
    expect(usedByUser.get('user_alice')).toBe(SVG_SPOOF_BYTES.length);

    // Attacker uploads SVG XSS payload directly to R2
    r2Objects.set(r2Key, { bytes: SVG_SPOOF_BYTES, contentType: 'image/jpeg' });

    const req2 = new NextRequest('http://localhost:3000/api/media/complete', {
      method: 'POST',
      headers: { Authorization: `Bearer ${TOKEN_A}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ mediaId }),
    });
    const res2 = await handleCompleteUpload(req2, deps);
    expect(res2.status).toBe(422);
    expect(deletedR2Keys).toContain(r2Key);
    expect(rows.has(mediaId)).toBe(false);
    expect(usedByUser.get('user_alice')).toBe(0);
  });

  it('forces attachment disposition for PDFs and blocks mass assignment + bad sort', async () => {
    const { deps, uploadValidFile } = createInMemoryHarness();
    const pdfId = await uploadValidFile(TOKEN_A, 'tax.pdf', 'application/pdf', PDF_BYTES);

    const urlRes = await handleGetMediaUrl(
      new NextRequest(`http://localhost:3000/api/media/${pdfId}/url`, {
        headers: { Authorization: `Bearer ${TOKEN_A}` },
      }),
      pdfId,
      deps
    );
    expect(urlRes.status).toBe(200);
    const data = (await urlRes.json()) as { disposition: string };
    expect(data.disposition).toBe('attachment');

    // Mass assignment attempt: sending extra privileged keys is rejected by strict Zod schema
    const massAssignRes = await handleUploadUrl(
      new NextRequest('http://localhost:3000/api/media/upload-url', {
        method: 'POST',
        headers: { Authorization: `Bearer ${TOKEN_A}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          fileName: 'ok.jpg',
          mimeType: 'image/jpeg',
          fileSize: 100,
          userId: 'user_bob',
          status: 'active',
        }),
      }),
      deps
    );
    expect(massAssignRes.status).toBe(422);

    // Injection attempt in sort query parameter
    const badSortRes = await handleListMedia(
      new NextRequest('http://localhost:3000/api/media?sort=created_at;DROP%20TABLE%20media_items', {
        headers: { Authorization: `Bearer ${TOKEN_A}` },
      }),
      deps
    );
    expect(badSortRes.status).toBe(422);
  });

  it('enforces quota, cursor pagination, and Trash-first permanent delete with R2 cleanup', async () => {
    const { deps, deletedR2Keys, uploadValidFile } = createInMemoryHarness(25);
    const id1 = await uploadValidFile(TOKEN_A, 'one.jpg', 'image/jpeg', JPEG_BYTES); // 10B
    const id2 = await uploadValidFile(TOKEN_A, 'two.jpg', 'image/jpeg', JPEG_BYTES); // 10B

    // Third 10B upload exceeds 25B quota
    const overQuotaRes = await handleUploadUrl(
      new NextRequest('http://localhost:3000/api/media/upload-url', {
        method: 'POST',
        headers: { Authorization: `Bearer ${TOKEN_A}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ fileName: 'three.jpg', mimeType: 'image/jpeg', fileSize: 10 }),
      }),
      deps
    );
    expect(overQuotaRes.status).toBe(413);

    // Cursor pagination with limit=1 returns distinct pages
    const page1Res = await handleListMedia(
      new NextRequest('http://localhost:3000/api/media?limit=1', {
        headers: { Authorization: `Bearer ${TOKEN_A}` },
      }),
      deps
    );
    const page1 = (await page1Res.json()) as { items: { id: string }[]; nextCursor: string | null };
    expect(page1.items).toHaveLength(1);
    expect(page1.nextCursor).toBeTruthy();

    const page2Res = await handleListMedia(
      new NextRequest(`http://localhost:3000/api/media?limit=1&cursor=${page1.nextCursor}`, {
        headers: { Authorization: `Bearer ${TOKEN_A}` },
      }),
      deps
    );
    const page2 = (await page2Res.json()) as { items: { id: string }[]; nextCursor: string | null };
    expect(page2.items).toHaveLength(1);
    expect(page2.items[0]!.id).not.toBe(page1.items[0]!.id);
    expect(new Set([page1.items[0]!.id, page2.items[0]!.id])).toEqual(new Set([id1, id2]));
    expect(page2.nextCursor).toBeNull();

    // Permanent delete blocked while item is still active (must be in Trash first)
    const directDelRes = await handleMutateSingle(
      new NextRequest(`http://localhost:3000/api/media/${id1}`, {
        method: 'PATCH',
        headers: { Authorization: `Bearer ${TOKEN_A}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'permanent_delete' }),
      }),
      id1,
      deps
    );
    expect(directDelRes.status).toBe(404);

    // Trash -> Permanent Delete deletes R2 object and frees quota
    await handleMutateSingle(
      new NextRequest(`http://localhost:3000/api/media/${id1}`, {
        method: 'PATCH',
        headers: { Authorization: `Bearer ${TOKEN_A}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'trash' }),
      }),
      id1,
      deps
    );
    const permDelRes = await handleMutateSingle(
      new NextRequest(`http://localhost:3000/api/media/${id1}`, {
        method: 'PATCH',
        headers: { Authorization: `Bearer ${TOKEN_A}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'permanent_delete' }),
      }),
      id1,
      deps
    );
    expect(permDelRes.status).toBe(200);
    expect(deletedR2Keys.some((k) => k.endsWith(id1))).toBe(true);

    const quotaRes = await handleGetQuota(
      new NextRequest('http://localhost:3000/api/media/quota', {
        headers: { Authorization: `Bearer ${TOKEN_A}` },
      }),
      deps
    );
    const quota = (await quotaRes.json()) as { usedBytes: number };
    expect(quota.usedBytes).toBe(10);
  });

  it('enforces per-user rate limit (429) and refuses missing Redis in production', async () => {
    const { deps } = createInMemoryHarness(10_000_000);
    let lastStatus = 200;
    for (let i = 0; i < 31; i++) {
      const res = await handleUploadUrl(
        new NextRequest('http://localhost:3000/api/media/upload-url', {
          method: 'POST',
          headers: { Authorization: `Bearer ${TOKEN_A}`, 'Content-Type': 'application/json' },
          body: JSON.stringify({ fileName: `f${i}.jpg`, mimeType: 'image/jpeg', fileSize: 10 }),
        }),
        deps
      );
      lastStatus = res.status;
    }
    expect(lastStatus).toBe(429);

    // Production fail-closed guard against in-memory rate limiting
    const prevEnv = process.env.NODE_ENV;
    const prevUrl = process.env.UPSTASH_REDIS_REST_URL;
    try {
      (process.env as Record<string, string | undefined>).NODE_ENV = 'production';
      delete process.env.UPSTASH_REDIS_REST_URL;
      await expect(checkRateLimit('uploadUrl', 'user_alice')).rejects.toThrow(
        /Distributed rate limiting requires/
      );
    } finally {
      (process.env as Record<string, string | undefined>).NODE_ENV = prevEnv;
      if (prevUrl) process.env.UPSTASH_REDIS_REST_URL = prevUrl;
    }
  });

  it('verifies single-round-trip upload completion with parallel WebP thumbnail and immediate thumbnailUrl', async () => {
    const { deps, rows, r2Objects, deletedR2Keys } = createInMemoryHarness(100_000);

    const req1 = new NextRequest('http://localhost:3000/api/media/upload-url', {
      method: 'POST',
      headers: { Authorization: `Bearer ${TOKEN_A}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        fileName: 'photo.jpg',
        mimeType: 'image/jpeg',
        fileSize: JPEG_BYTES.length,
        thumbSize: WEBP_BYTES.length,
      }),
    });
    const res1 = await handleUploadUrl(req1, deps);
    expect(res1.status).toBe(201);
    const ticket = (await res1.json()) as {
      mediaId: string;
      uploadUrl: string;
      thumbUploadUrl: string | null;
    };
    expect(ticket.thumbUploadUrl).toBeTruthy();

    const row = rows.get(ticket.mediaId)!;
    expect(row.thumbR2Key).toBeTruthy();
    r2Objects.set(row.r2Key, { bytes: JPEG_BYTES, contentType: 'image/jpeg' });
    r2Objects.set(row.thumbR2Key!, { bytes: WEBP_BYTES, contentType: 'image/webp' });

    const res2 = await handleCompleteUpload(
      new NextRequest('http://localhost:3000/api/media/complete', {
        method: 'POST',
        headers: { Authorization: `Bearer ${TOKEN_A}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ mediaId: ticket.mediaId, uploadedThumb: true }),
      }),
      deps
    );
    expect(res2.status).toBe(200);
    const completed = (await res2.json()) as {
      item: { hasThumbnail: boolean; thumbnailUrl: string | null };
    };
    expect(completed.item.hasThumbnail).toBe(true);
    expect(completed.item.thumbnailUrl).toContain(encodeURIComponent(row.thumbR2Key!));

    // Spoofed thumbnail uploaded alongside valid image: rejects & deletes bad thumb while activating main image safely
    const req3 = new NextRequest('http://localhost:3000/api/media/upload-url', {
      method: 'POST',
      headers: { Authorization: `Bearer ${TOKEN_A}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        fileName: 'photo2.jpg',
        mimeType: 'image/jpeg',
        fileSize: JPEG_BYTES.length,
        thumbSize: SVG_SPOOF_BYTES.length,
      }),
    });
    const res3 = await handleUploadUrl(req3, deps);
    const ticket2 = (await res3.json()) as { mediaId: string };
    const row2 = rows.get(ticket2.mediaId)!;
    r2Objects.set(row2.r2Key, { bytes: JPEG_BYTES, contentType: 'image/jpeg' });
    r2Objects.set(row2.thumbR2Key!, { bytes: SVG_SPOOF_BYTES, contentType: 'image/webp' });

    const res4 = await handleCompleteUpload(
      new NextRequest('http://localhost:3000/api/media/complete', {
        method: 'POST',
        headers: { Authorization: `Bearer ${TOKEN_A}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ mediaId: ticket2.mediaId, uploadedThumb: true }),
      }),
      deps
    );
    expect(res4.status).toBe(200);
    const completed2 = (await res4.json()) as {
      item: { hasThumbnail: boolean; thumbnailUrl: string | null };
    };
    expect(completed2.item.hasThumbnail).toBe(false);
    expect(deletedR2Keys).toContain(row2.thumbR2Key!);
    expect(completed2.item.thumbnailUrl).toContain(encodeURIComponent(row2.r2Key));
  });
});
