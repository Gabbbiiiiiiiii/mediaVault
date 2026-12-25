import crypto from 'node:crypto';
import { and, desc, eq, inArray, lt, ne, or, sql } from 'drizzle-orm';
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
  MAX_ADMIN_USER_QUOTA_BYTES,
  MIN_ADMIN_USER_QUOTA_BYTES,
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

export class UploadIdConflictError extends Error {
  constructor(message = 'Upload identifier conflict') {
    super(message);
    this.name = 'UploadIdConflictError';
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
  mediaId?: string;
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
      const mediaId = input.mediaId ?? crypto.randomUUID();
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

        // Idempotent retry support: reuse matching pending reservation or detect prior completion
        if (input.mediaId) {
          const [existing] = await tx
            .select()
            .from(mediaItems)
            .where(eq(mediaItems.id, mediaId))
            .limit(1);

          if (existing) {
            if (existing.userId !== userId) {
              throw new UploadIdConflictError();
            }
            if (existing.status !== 'pending') {
              return existing;
            }
            if (existing.fileSize !== input.fileSize || existing.mimeType !== input.mimeType) {
              throw new UploadIdConflictError(
                'Pending upload metadata does not match reserved upload'
              );
            }
            if (thumbR2Key && !existing.thumbR2Key) {
              const [updated] = await tx
                .update(mediaItems)
                .set({ thumbR2Key, updatedAt: new Date() })
                .where(and(eq(mediaItems.id, mediaId), eq(mediaItems.userId, userId)))
                .returning();
              return updated ?? existing;
            }
            return existing;
          }
        }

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
      // Run quota row lookup and combined (status, category) aggregation in parallel (1 RTT instead of 3)
      const [quotaRows, groupedCounts] = await Promise.all([
        db
          .select()
          .from(userQuotas)
          .where(eq(userQuotas.userId, userId))
          .limit(1),
        db
          .select({
            status: mediaItems.status,
            category: mediaItems.category,
            count: sql<number>`COUNT(*)::int`,
          })
          .from(mediaItems)
          .where(eq(mediaItems.userId, userId))
          .groupBy(mediaItems.status, mediaItems.category),
      ]);

      const quotaRow = quotaRows[0];
      const countsByStatus: Record<Exclude<MediaStatus, 'pending'>, number> = {
        active: 0,
        archived: 0,
        deleted: 0,
      };
      const countsByCategory: Record<MediaCategory, number> = {
        image: 0,
        video: 0,
        file: 0,
      };

      for (const row of groupedCounts) {
        const count = Number(row.count);
        if (row.status !== 'pending') {
          countsByStatus[row.status] += count;
        }
        if (row.status === 'active') {
          countsByCategory[row.category] += count;
        }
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

export interface AdminSystemAggregates {
  totalStoredBytes: number;
  bytesByStatus: Record<MediaStatus, number>;
  countsByStatus: Record<MediaStatus, number>;
  countsByCategory: Record<MediaCategory, number>;
  totalMediaItems: number;
  totalThumbnails: number;
  recentUploads30d: number;
  pgDatabaseSizeBytes: number;
}

export interface AdminUserStorageAggregate {
  userId: string;
  usedBytes: number;
  quotaBytes: number;
  storedBytes: number;
  countsByStatus: Record<MediaStatus, number>;
}

export interface AdminRepository {
  getSystemAggregateMetrics(): Promise<AdminSystemAggregates>;
  listUserStorageAggregates(): Promise<AdminUserStorageAggregate[]>;
  setUserQuotaBytes(
    targetUserId: string,
    quotaBytes: number
  ): Promise<{ userId: string; usedBytes: number; quotaBytes: number }>;
}

/**
 * Strictly aggregate-only repository for server-verified administrators.
 * NEVER selects individual media filenames, R2 keys, or file contents — preserving strict user file privacy.
 */
export function createAdminRepo(db: VaultDatabase = getDb()): AdminRepository {
  return {
    async getSystemAggregateMetrics() {
      const [statusRows, categoryRows, extrasRows, dbSizeRes] = await Promise.all([
        db
          .select({
            status: mediaItems.status,
            count: sql<number>`COUNT(*)::int`,
            bytes: sql<string>`COALESCE(SUM(${mediaItems.fileSize}), 0)::text`,
          })
          .from(mediaItems)
          .groupBy(mediaItems.status),
        db
          .select({
            category: mediaItems.category,
            count: sql<number>`COUNT(*)::int`,
          })
          .from(mediaItems)
          .where(ne(mediaItems.status, 'pending'))
          .groupBy(mediaItems.category),
        db
          .select({
            totalThumbs: sql<number>`COUNT(${mediaItems.thumbR2Key})::int`,
            recentUploads30d: sql<number>`COUNT(*) FILTER (WHERE ${mediaItems.createdAt} >= NOW() - INTERVAL '30 days')::int`,
          })
          .from(mediaItems)
          .where(ne(mediaItems.status, 'pending')),
        db
          .execute<{ db_bytes: string }>(
            sql`SELECT pg_database_size(current_database())::text AS db_bytes`
          )
          .catch(() => ({ rows: [{ db_bytes: '0' }] })),
      ]);

      const bytesByStatus: Record<MediaStatus, number> = {
        pending: 0,
        active: 0,
        archived: 0,
        deleted: 0,
      };
      const countsByStatus: Record<MediaStatus, number> = {
        pending: 0,
        active: 0,
        archived: 0,
        deleted: 0,
      };

      // Exclude un-uploaded 'pending' reservations from live R2 stored totals
      let totalStoredBytes = 0;
      let totalMediaItems = 0;
      for (const row of statusRows) {
        const count = Number(row.count ?? 0);
        const bytes = Number(row.bytes ?? 0);
        countsByStatus[row.status] = count;
        bytesByStatus[row.status] = bytes;
        if (row.status !== 'pending') {
          totalMediaItems += count;
          totalStoredBytes += bytes;
        }
      }

      const countsByCategory: Record<MediaCategory, number> = {
        image: 0,
        video: 0,
        file: 0,
      };
      for (const row of categoryRows) {
        countsByCategory[row.category] = Number(row.count ?? 0);
      }

      const extras = extrasRows[0];
      const dbSizeRow = dbSizeRes.rows[0];

      return {
        totalStoredBytes,
        bytesByStatus,
        countsByStatus,
        countsByCategory,
        totalMediaItems,
        totalThumbnails: Number(extras?.totalThumbs ?? 0),
        recentUploads30d: Number(extras?.recentUploads30d ?? 0),
        pgDatabaseSizeBytes: Number(dbSizeRow?.db_bytes ?? 0),
      };
    },

    async listUserStorageAggregates() {
      const defaultQuota = getDefaultUserQuotaBytes();
      const [quotaRows, mediaAggRows] = await Promise.all([
        db
          .select({
            userId: userQuotas.userId,
            usedBytes: userQuotas.usedBytes,
            quotaBytes: userQuotas.quotaBytes,
          })
          .from(userQuotas),
        db
          .select({
            userId: mediaItems.userId,
            status: mediaItems.status,
            count: sql<number>`COUNT(*)::int`,
            bytes: sql<string>`COALESCE(SUM(${mediaItems.fileSize}), 0)::text`,
          })
          .from(mediaItems)
          .groupBy(mediaItems.userId, mediaItems.status),
      ]);

      const byUser = new Map<string, AdminUserStorageAggregate>();

      const ensure = (userId: string): AdminUserStorageAggregate => {
        let existing = byUser.get(userId);
        if (!existing) {
          existing = {
            userId,
            usedBytes: 0,
            quotaBytes: defaultQuota,
            storedBytes: 0,
            countsByStatus: { pending: 0, active: 0, archived: 0, deleted: 0 },
          };
          byUser.set(userId, existing);
        }
        return existing;
      };

      for (const q of quotaRows) {
        const entry = ensure(q.userId);
        entry.usedBytes = Number(q.usedBytes ?? 0);
        entry.quotaBytes = Number(q.quotaBytes ?? defaultQuota);
      }

      for (const m of mediaAggRows) {
        const entry = ensure(m.userId);
        entry.countsByStatus[m.status] = Number(m.count ?? 0);
        if (m.status !== 'pending') {
          entry.storedBytes += Number(m.bytes ?? 0);
        }
      }

      return Array.from(byUser.values());
    },

    async setUserQuotaBytes(targetUserId, quotaBytes) {
      if (
        !Number.isSafeInteger(quotaBytes) ||
        quotaBytes < MIN_ADMIN_USER_QUOTA_BYTES ||
        quotaBytes > MAX_ADMIN_USER_QUOTA_BYTES
      ) {
        throw new Error('Quota bytes out of permitted bounds');
      }

      const now = new Date();
      return db.transaction(async (tx) => {
        const [sumRow] = await tx
          .select({
            totalBytes: sql<string>`COALESCE(SUM(${mediaItems.fileSize}), 0)::text`,
          })
          .from(mediaItems)
          .where(eq(mediaItems.userId, targetUserId));

        const initialUsedBytes = Number(sumRow?.totalBytes ?? 0);

        const [row] = await tx
          .insert(userQuotas)
          .values({
            userId: targetUserId,
            usedBytes: initialUsedBytes,
            quotaBytes,
            updatedAt: now,
          })
          .onConflictDoUpdate({
            target: userQuotas.userId,
            set: {
              quotaBytes,
              updatedAt: now,
            },
          })
          .returning({
            userId: userQuotas.userId,
            usedBytes: userQuotas.usedBytes,
            quotaBytes: userQuotas.quotaBytes,
          });

        if (!row) {
          throw new Error('Failed to update user quota');
        }

        return {
          userId: row.userId,
          usedBytes: Number(row.usedBytes ?? 0),
          quotaBytes: Number(row.quotaBytes ?? quotaBytes),
        };
      });
    },
  };
}
