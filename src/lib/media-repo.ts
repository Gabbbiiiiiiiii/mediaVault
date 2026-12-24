import crypto from 'node:crypto';
import { and, desc, eq, inArray, lt, or, sql } from 'drizzle-orm';
import { getDb, type VaultDatabase } from '@/db';
import {
  mediaItems,
  userQuotas,
  type MediaCategory,
  type MediaItem,
  type MediaStatus,
} from '@/db/schema';
import { buildR2Key } from './magic-bytes';
import {
  decodeCursor,
  encodeCursor,
  getDefaultUserQuotaBytes,
  type MediaAction,
} from './validation';

export class QuotaExceededError extends Error {
  readonly usedBytes: number;
  readonly quotaBytes: number;

  constructor(usedBytes: number, quotaBytes: number) {
    super('Storage quota exceeded');
    this.name = 'QuotaExceededError';
    this.usedBytes = usedBytes;
    this.quotaBytes = quotaBytes;
  }
}

export interface ListMediaInput {
  status: Exclude<MediaStatus, 'pending'>;
  category?: MediaCategory;
  sort: 'newest' | 'largest';
  cursor?: string;
  limit: number;
}

export interface ListMediaResult {
  items: MediaItem[];
  nextCursor: string | null;
}

export interface ReserveUploadInput {
  originalName: string;
  mimeType: string;
  category: MediaCategory;
  fileSize: number;
  width?: number;
  height?: number;
  durationMs?: number;
  hasClientThumb?: boolean;
}

export interface QuotaSummary {
  usedBytes: number;
  quotaBytes: number;
  countsByStatus: Record<Exclude<MediaStatus, 'pending'>, number>;
  countsByCategory: Record<MediaCategory, number>;
}

export interface MediaRepository {
  reserveUpload(userId: string, input: ReserveUploadInput): Promise<MediaItem>;
  getOwnedMedia(userId: string, mediaId: string): Promise<MediaItem | null>;
  activateUpload(
    userId: string,
    mediaId: string,
    verifiedMime: string,
    thumbR2Key: string | null
  ): Promise<MediaItem | null>;
  abortPendingUpload(userId: string, mediaId: string): Promise<MediaItem | null>;
  listMedia(userId: string, input: ListMediaInput): Promise<ListMediaResult>;
  applyActionBatch(
    userId: string,
    ids: string[],
    action: Exclude<MediaAction, 'permanent_delete'>
  ): Promise<MediaItem[]>;
  getTrashItemsForPermanentDelete(userId: string, ids: string[]): Promise<MediaItem[]>;
  finalizePermanentDelete(userId: string, ids: string[]): Promise<number>;
  getQuotaSummary(userId: string): Promise<QuotaSummary>;
}

/**
 * Single owner-scoped data access repository.
 * Every read, mutation, batch operation, and quota update strictly binds `user_id = userId`.
 */
export function createMediaRepo(db: VaultDatabase = getDb()): MediaRepository {
  return {
    async reserveUpload(userId, input) {
      const mediaId = crypto.randomUUID();
      const r2Key = buildR2Key(userId, mediaId, 'original');
      const thumbR2Key = input.hasClientThumb
        ? buildR2Key(userId, mediaId, 'thumb')
        : null;
      const defaultQuota = getDefaultUserQuotaBytes();

      return db.transaction(async (tx) => {
        await tx
          .insert(userQuotas)
          .values({
            userId,
            usedBytes: 0,
            quotaBytes: defaultQuota,
          })
          .onConflictDoNothing({ target: userQuotas.userId });

        // Row-level lock prevents concurrent uploads from racing past quota
        const locked = await tx.execute<{ used_bytes: string; quota_bytes: string }>(
          sql`SELECT used_bytes, quota_bytes FROM user_quotas WHERE user_id = ${userId} FOR UPDATE`
        );
        const quotaRow = locked.rows[0];
        const usedBytes = Number(quotaRow?.used_bytes ?? 0);
        const quotaBytes = Number(quotaRow?.quota_bytes ?? defaultQuota);

        if (usedBytes + input.fileSize > quotaBytes) {
          throw new QuotaExceededError(usedBytes, quotaBytes);
        }

        await tx
          .update(userQuotas)
          .set({
            usedBytes: sql`${userQuotas.usedBytes} + ${input.fileSize}`,
            updatedAt: new Date(),
          })
          .where(eq(userQuotas.userId, userId));

        const [inserted] = await tx
          .insert(mediaItems)
          .values({
            id: mediaId,
            userId,
            r2Key,
            thumbR2Key,
            originalName: input.originalName,
            mimeType: input.mimeType,
            category: input.category,
            fileSize: input.fileSize,
            width: input.width ?? null,
            height: input.height ?? null,
            durationMs: input.durationMs ?? null,
            status: 'pending',
          })
          .returning();

        if (!inserted) {
          throw new Error('Failed to create pending media record');
        }
        return inserted;
      });
    },

    async getOwnedMedia(userId, mediaId) {
      const [row] = await db
        .select()
        .from(mediaItems)
        .where(and(eq(mediaItems.id, mediaId), eq(mediaItems.userId, userId)))
        .limit(1);
      return row ?? null;
    },

    async activateUpload(userId, mediaId, verifiedMime, thumbR2Key) {
      const [updated] = await db
        .update(mediaItems)
        .set({
          status: 'active',
          verifiedMime,
          thumbR2Key,
          updatedAt: new Date(),
        })
        .where(
          and(
            eq(mediaItems.id, mediaId),
            eq(mediaItems.userId, userId),
            eq(mediaItems.status, 'pending')
          )
        )
        .returning();
      return updated ?? null;
    },

    async abortPendingUpload(userId, mediaId) {
      return db.transaction(async (tx) => {
        const [removed] = await tx
          .delete(mediaItems)
          .where(
            and(
              eq(mediaItems.id, mediaId),
              eq(mediaItems.userId, userId),
              eq(mediaItems.status, 'pending')
            )
          )
          .returning();

        if (!removed) return null;

        await tx
          .update(userQuotas)
          .set({
            usedBytes: sql`GREATEST(0, ${userQuotas.usedBytes} - ${removed.fileSize})`,
            updatedAt: new Date(),
          })
          .where(eq(userQuotas.userId, userId));

        return removed;
      });
    },

    async listMedia(userId, input) {
      const conditions = [
        eq(mediaItems.userId, userId),
        eq(mediaItems.status, input.status),
      ];

      if (input.category) {
        conditions.push(eq(mediaItems.category, input.category));
      }

      if (input.cursor) {
        const decoded = decodeCursor(input.cursor, input.sort);
        if (decoded) {
          if (decoded.sort === 'newest') {
            const cursorDate = new Date(decoded.createdAt);
            const keyset = or(
              lt(mediaItems.createdAt, cursorDate),
              and(eq(mediaItems.createdAt, cursorDate), lt(mediaItems.id, decoded.id))
            );
            if (keyset) conditions.push(keyset);
          } else {
            const keyset = or(
              lt(mediaItems.fileSize, decoded.fileSize),
              and(eq(mediaItems.fileSize, decoded.fileSize), lt(mediaItems.id, decoded.id))
            );
            if (keyset) conditions.push(keyset);
          }
        }
      }

      // Static sort allowlist (never interpolates user input into ORDER BY)
      const orderBy =
        input.sort === 'largest'
          ? [desc(mediaItems.fileSize), desc(mediaItems.id)]
          : [desc(mediaItems.createdAt), desc(mediaItems.id)];

      const rows = await db
        .select()
        .from(mediaItems)
        .where(and(...conditions))
        .orderBy(...orderBy)
        .limit(input.limit + 1);

      const hasMore = rows.length > input.limit;
      const pageItems = hasMore ? rows.slice(0, input.limit) : rows;
      const last = pageItems[pageItems.length - 1];

      let nextCursor: string | null = null;
      if (hasMore && last) {
        nextCursor =
          input.sort === 'largest'
            ? encodeCursor({ sort: 'largest', fileSize: last.fileSize, id: last.id })
            : encodeCursor({
                sort: 'newest',
                createdAt: last.createdAt.toISOString(),
                id: last.id,
              });
      }

      return { items: pageItems, nextCursor };
    },

    async applyActionBatch(userId, ids, action) {
      if (ids.length === 0) return [];
      const now = new Date();

      const updateValues: Partial<MediaItem> =
        action === 'archive'
          ? { status: 'archived', deletedAt: null, updatedAt: now }
          : action === 'unarchive' || action === 'restore'
            ? { status: 'active', deletedAt: null, updatedAt: now }
            : { status: 'deleted', deletedAt: now, updatedAt: now };

      const allowedFromStatuses: MediaStatus[] =
        action === 'archive'
          ? ['active']
          : action === 'unarchive'
            ? ['archived']
            : action === 'restore'
              ? ['deleted', 'archived']
              : ['active', 'archived'];

      return db
        .update(mediaItems)
        .set(updateValues)
        .where(
          and(
            eq(mediaItems.userId, userId),
            inArray(mediaItems.id, ids),
            inArray(mediaItems.status, allowedFromStatuses)
          )
        )
        .returning();
    },

    async getTrashItemsForPermanentDelete(userId, ids) {
      if (ids.length === 0) return [];
      return db
        .select()
        .from(mediaItems)
        .where(
          and(
            eq(mediaItems.userId, userId),
            inArray(mediaItems.id, ids),
            eq(mediaItems.status, 'deleted')
          )
        );
    },

    async finalizePermanentDelete(userId, ids) {
      if (ids.length === 0) return 0;

      return db.transaction(async (tx) => {
        const deletedRows = await tx
          .delete(mediaItems)
          .where(
            and(
              eq(mediaItems.userId, userId),
              inArray(mediaItems.id, ids),
              eq(mediaItems.status, 'deleted')
            )
          )
          .returning({ id: mediaItems.id, fileSize: mediaItems.fileSize });

        if (deletedRows.length === 0) return 0;

        const freedBytes = deletedRows.reduce((acc, r) => acc + r.fileSize, 0);
        await tx
          .update(userQuotas)
          .set({
            usedBytes: sql`GREATEST(0, ${userQuotas.usedBytes} - ${freedBytes})`,
            updatedAt: new Date(),
          })
          .where(eq(userQuotas.userId, userId));

        return deletedRows.length;
      });
    },

    async getQuotaSummary(userId) {
      const defaultQuota = getDefaultUserQuotaBytes();
      const [quotaRow] = await db
        .select()
        .from(userQuotas)
        .where(eq(userQuotas.userId, userId))
        .limit(1);

      const statusCounts = await db
        .select({
          status: mediaItems.status,
          count: sql<number>`COUNT(*)::int`,
        })
        .from(mediaItems)
        .where(eq(mediaItems.userId, userId))
        .groupBy(mediaItems.status);

      const categoryCounts = await db
        .select({
          category: mediaItems.category,
          count: sql<number>`COUNT(*)::int`,
        })
        .from(mediaItems)
        .where(and(eq(mediaItems.userId, userId), eq(mediaItems.status, 'active')))
        .groupBy(mediaItems.category);

      const countsByStatus: Record<Exclude<MediaStatus, 'pending'>, number> = {
        active: 0,
        archived: 0,
        deleted: 0,
      };
      for (const row of statusCounts) {
        if (row.status !== 'pending') {
          countsByStatus[row.status] = Number(row.count);
        }
      }

      const countsByCategory: Record<MediaCategory, number> = {
        image: 0,
        video: 0,
        file: 0,
      };
      for (const row of categoryCounts) {
        countsByCategory[row.category] = Number(row.count);
      }

      return {
        usedBytes: quotaRow?.usedBytes ?? 0,
        quotaBytes: quotaRow?.quotaBytes ?? defaultQuota,
        countsByStatus,
        countsByCategory,
      };
    },
  };
}
