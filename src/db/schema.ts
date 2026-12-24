import { sql } from 'drizzle-orm';
import {
  bigint,
  check,
  index,
  integer,
  pgEnum,
  pgTable,
  text,
  timestamp,
  uuid,
} from 'drizzle-orm/pg-core';

export const mediaStatusEnum = pgEnum('media_status', [
  'pending',
  'active',
  'archived',
  'deleted',
]);

export const mediaCategoryEnum = pgEnum('media_category', [
  'image',
  'video',
  'file',
]);

export const mediaItems = pgTable(
  'media_items',
  {
    id: uuid('id').defaultRandom().primaryKey(),
    userId: text('user_id').notNull(),
    r2Key: text('r2_key').notNull().unique(),
    thumbR2Key: text('thumb_r2_key'),
    originalName: text('original_name').notNull(),
    mimeType: text('mime_type').notNull(),
    verifiedMime: text('verified_mime'),
    category: mediaCategoryEnum('category').notNull(),
    fileSize: bigint('file_size', { mode: 'number' }).notNull(),
    width: integer('width'),
    height: integer('height'),
    durationMs: integer('duration_ms'),
    status: mediaStatusEnum('status').notNull().default('pending'),
    deletedAt: timestamp('deleted_at', { withTimezone: true }),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
    updatedAt: timestamp('updated_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [
    check('media_items_file_size_positive', sql`${table.fileSize} > 0`),
    // Primary keyset pagination index for Library / Archive / Trash views
    index('idx_media_user_status_created').on(
      table.userId,
      table.status,
      table.createdAt.desc(),
      table.id.desc()
    ),
    // Filtered keyset pagination index by category (image / video / file)
    index('idx_media_user_status_cat_created').on(
      table.userId,
      table.status,
      table.category,
      table.createdAt.desc(),
      table.id.desc()
    ),
    // Sort-by-size index
    index('idx_media_user_status_size').on(
      table.userId,
      table.status,
      table.fileSize.desc(),
      table.id.desc()
    ),
    // Partial index for daily 30-day Trash hard-delete cron
    index('idx_media_purge_deleted')
      .on(table.deletedAt)
      .where(sql`${table.status} = 'deleted'`),
    // Partial index for sweeping abandoned pending uploads (> 24h)
    index('idx_media_purge_pending')
      .on(table.createdAt)
      .where(sql`${table.status} = 'pending'`),
  ]
);

export const userQuotas = pgTable(
  'user_quotas',
  {
    userId: text('user_id').primaryKey(),
    usedBytes: bigint('used_bytes', { mode: 'number' }).notNull().default(0),
    quotaBytes: bigint('quota_bytes', { mode: 'number' }).notNull().default(10_737_418_240),
    updatedAt: timestamp('updated_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [
    check('user_quotas_used_non_negative', sql`${table.usedBytes} >= 0`),
    check('user_quotas_quota_positive', sql`${table.quotaBytes} > 0`),
  ]
);

export type MediaItem = typeof mediaItems.$inferSelect;
export type NewMediaItem = typeof mediaItems.$inferInsert;
export type MediaStatus = (typeof mediaStatusEnum.enumValues)[number];
export type MediaCategory = (typeof mediaCategoryEnum.enumValues)[number];
export type UserQuota = typeof userQuotas.$inferSelect;
