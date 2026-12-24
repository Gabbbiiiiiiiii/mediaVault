import { sql } from 'drizzle-orm';
import {
  bigint,
  check,
  foreignKey,
  index,
  integer,
  pgEnum,
  pgTable,
  text,
  timestamp,
  unique,
  uniqueIndex,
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

/**
 * Per-user zero-knowledge Password Vault KDF parameters and encrypted verifier sentinel.
 * The server never receives the user's master passphrase or derived AES-256-GCM key.
 */
export const passwordVaultConfigs = pgTable(
  'password_vault_configs',
  {
    userId: text('user_id').primaryKey(),
    vaultId: uuid('vault_id').notNull(),
    kdfSalt: text('kdf_salt').notNull(),
    kdfIterations: integer('kdf_iterations').notNull().default(600_000),
    verifierIv: text('verifier_iv').notNull(),
    verifierCiphertext: text('verifier_ciphertext').notNull(),
    version: integer('version').notNull().default(1),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
    updatedAt: timestamp('updated_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [
    unique('uq_password_vault_user_epoch').on(table.userId, table.vaultId),
    check(
      'password_vault_configs_iterations_range',
      sql`${table.kdfIterations} >= 310000 AND ${table.kdfIterations} <= 2000000`
    ),
    check('password_vault_configs_version_positive', sql`${table.version} >= 1`),
  ]
);

/**
 * Owner-scoped zero-knowledge encrypted password entries (AES-256-GCM ciphertext + 96-bit IV).
 * All sensitive fields (title, website, username, password, notes, category) reside strictly inside ciphertext.
 * Composite FK (user_id, vault_id) guarantees entries can never outlive or cross a vault reset epoch.
 */
export const passwordEntries = pgTable(
  'password_entries',
  {
    id: uuid('id').primaryKey(),
    userId: text('user_id').notNull(),
    vaultId: uuid('vault_id').notNull(),
    iv: text('iv').notNull(),
    ciphertext: text('ciphertext').notNull(),
    version: integer('version').notNull().default(1),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
    updatedAt: timestamp('updated_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [
    foreignKey({
      columns: [table.userId, table.vaultId],
      foreignColumns: [passwordVaultConfigs.userId, passwordVaultConfigs.vaultId],
      name: 'fk_password_entries_vault_epoch',
    }).onDelete('cascade'),
    uniqueIndex('uq_password_entries_user_iv').on(table.userId, table.iv),
    index('idx_password_entries_user_updated').on(
      table.userId,
      table.updatedAt.desc(),
      table.id.desc()
    ),
    check('password_entries_version_positive', sql`${table.version} >= 1`),
  ]
);

export type MediaItem = typeof mediaItems.$inferSelect;
export type NewMediaItem = typeof mediaItems.$inferInsert;
export type MediaStatus = (typeof mediaStatusEnum.enumValues)[number];
export type MediaCategory = (typeof mediaCategoryEnum.enumValues)[number];
export type UserQuota = typeof userQuotas.$inferSelect;
export type PasswordVaultConfig = typeof passwordVaultConfigs.$inferSelect;
export type PasswordEntryRow = typeof passwordEntries.$inferSelect;
