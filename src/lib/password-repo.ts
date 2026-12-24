import { and, desc, eq, lt, or, sql } from 'drizzle-orm';
import { getDb, type VaultDatabase } from '@/db';
import {
  passwordEntries,
  passwordVaultConfigs,
  type PasswordEntryRow,
  type PasswordVaultConfig,
} from '@/db/schema';
import {
  MAX_PASSWORD_ENTRIES_PER_USER,
  MAX_PASSWORD_PAGE_SIZE,
  type PasswordCursor,
} from './validation';

export class VaultAlreadyConfiguredError extends Error {
  constructor() {
    super('Password vault is already configured');
    this.name = 'VaultAlreadyConfiguredError';
  }
}

export class VaultNotConfiguredError extends Error {
  constructor() {
    super('Password vault has not been initialized yet');
    this.name = 'VaultNotConfiguredError';
  }
}

export class VaultEpochMismatchError extends Error {
  constructor() {
    super('Password vault was reset on another session. Please lock and unlock again.');
    this.name = 'VaultEpochMismatchError';
  }
}

export class EntryIdConflictError extends Error {
  constructor() {
    super('Password entry identifier already exists');
    this.name = 'EntryIdConflictError';
  }
}

export class IvReuseError extends Error {
  constructor() {
    super('Duplicate encryption nonce (IV) rejected');
    this.name = 'IvReuseError';
  }
}

export class PasswordLimitExceededError extends Error {
  constructor() {
    super(`Maximum of ${MAX_PASSWORD_ENTRIES_PER_USER} saved passwords reached`);
    this.name = 'PasswordLimitExceededError';
  }
}

export interface PasswordVaultSetupInput {
  vaultId: string;
  kdfSalt: string;
  kdfIterations: number;
  verifierIv: string;
  verifierCiphertext: string;
  version: number;
}

export interface PasswordEntryCreateInput {
  id: string;
  vaultId: string;
  iv: string;
  ciphertext: string;
  version: number;
}

export interface PasswordEntryUpdateInput {
  vaultId: string;
  iv: string;
  ciphertext: string;
  version: number;
}

export interface PasswordVaultSnapshot {
  config: PasswordVaultConfig | null;
  entries: PasswordEntryRow[];
  totalCount: number;
  nextCursor: PasswordCursor | null;
}

export interface PasswordRepository {
  getVaultSnapshot(
    userId: string,
    opts?: { limit?: number; cursor?: PasswordCursor | null }
  ): Promise<PasswordVaultSnapshot>;
  createVaultConfig(
    userId: string,
    input: PasswordVaultSetupInput
  ): Promise<PasswordVaultConfig>;
  resetVault(userId: string): Promise<void>;
  createEntry(userId: string, input: PasswordEntryCreateInput): Promise<PasswordEntryRow>;
  updateEntry(
    userId: string,
    entryId: string,
    input: PasswordEntryUpdateInput
  ): Promise<PasswordEntryRow | null>;
  deleteEntry(userId: string, entryId: string): Promise<boolean>;
}

function getPgErrorInfo(err: unknown): { code?: string; constraint?: string } {
  if (typeof err !== 'object' || err === null) return {};
  const direct = err as { code?: unknown; constraint?: unknown; cause?: unknown };
  if (typeof direct.code === 'string') {
    return {
      code: direct.code,
      constraint: typeof direct.constraint === 'string' ? direct.constraint : undefined,
    };
  }
  if (typeof direct.cause === 'object' && direct.cause !== null) {
    const cause = direct.cause as { code?: unknown; constraint?: unknown };
    return {
      code: typeof cause.code === 'string' ? cause.code : undefined,
      constraint: typeof cause.constraint === 'string' ? cause.constraint : undefined,
    };
  }
  return {};
}

/**
 * Strictly owner-scoped repository for zero-knowledge encrypted Password Vault records.
 * Every read, insert, update, delete, and reset binds `user_id = userId` from a verified Firebase token
 * and serializes mutations against `password_vault_configs FOR UPDATE` with composite FK cascade integrity.
 */
export function createPasswordRepo(db: VaultDatabase = getDb()): PasswordRepository {
  return {
    async getVaultSnapshot(userId, opts) {
      const limit = Math.max(0, Math.min(MAX_PASSWORD_PAGE_SIZE, opts?.limit ?? MAX_PASSWORD_PAGE_SIZE));
      const cursor = opts?.cursor ?? null;

      return db.transaction(
        async (tx) => {
          const [config] = await tx
            .select()
            .from(passwordVaultConfigs)
            .where(eq(passwordVaultConfigs.userId, userId))
            .limit(1);

          if (!config) {
            return { config: null, entries: [], totalCount: 0, nextCursor: null };
          }

          const [countRow] = await tx
            .select({ count: sql<number>`COUNT(*)::int` })
            .from(passwordEntries)
            .where(
              and(
                eq(passwordEntries.userId, userId),
                eq(passwordEntries.vaultId, config.vaultId)
              )
            );
          const totalCount = Number(countRow?.count ?? 0);

          if (limit === 0) {
            return { config, entries: [], totalCount, nextCursor: null };
          }

          const whereParts = [
            eq(passwordEntries.userId, userId),
            eq(passwordEntries.vaultId, config.vaultId),
          ];

          if (cursor) {
            const cursorDate = new Date(cursor.updatedAt);
            const cursorPredicate = or(
              lt(passwordEntries.updatedAt, cursorDate),
              and(
                eq(passwordEntries.updatedAt, cursorDate),
                lt(passwordEntries.id, cursor.id)
              )
            );
            if (cursorPredicate) whereParts.push(cursorPredicate);
          }

          const rows = await tx
            .select()
            .from(passwordEntries)
            .where(and(...whereParts))
            .orderBy(desc(passwordEntries.updatedAt), desc(passwordEntries.id))
            .limit(limit + 1);

          const hasMore = rows.length > limit;
          const entries = hasMore ? rows.slice(0, limit) : rows;
          const last = entries[entries.length - 1];
          const nextCursor: PasswordCursor | null =
            hasMore && last
              ? { updatedAt: last.updatedAt.toISOString(), id: last.id }
              : null;

          return { config, entries, totalCount, nextCursor };
        },
        { isolationLevel: 'repeatable read', accessMode: 'read only' }
      );
    },

    async createVaultConfig(userId, input) {
      const now = new Date();
      const [inserted] = await db
        .insert(passwordVaultConfigs)
        .values({
          userId,
          vaultId: input.vaultId,
          kdfSalt: input.kdfSalt,
          kdfIterations: input.kdfIterations,
          verifierIv: input.verifierIv,
          verifierCiphertext: input.verifierCiphertext,
          version: input.version,
          createdAt: now,
          updatedAt: now,
        })
        .onConflictDoNothing({ target: passwordVaultConfigs.userId })
        .returning();

      if (!inserted) {
        throw new VaultAlreadyConfiguredError();
      }
      return inserted;
    },

    async resetVault(userId) {
      await db.transaction(async (tx) => {
        // Lock the config row FIRST so concurrent createEntry/updateEntry transactions serialize cleanly.
        // Deleting password_vault_configs cascades atomically to password_entries via composite FK.
        await tx.execute(
          sql`SELECT user_id FROM password_vault_configs WHERE user_id = ${userId} FOR UPDATE`
        );
        await tx.delete(passwordVaultConfigs).where(eq(passwordVaultConfigs.userId, userId));
      });
    },

    async createEntry(userId, input) {
      return db.transaction(async (tx) => {
        const configLock = await tx.execute<{
          user_id: string;
          vault_id: string;
          verifier_iv: string;
        }>(
          sql`SELECT user_id, vault_id, verifier_iv FROM password_vault_configs WHERE user_id = ${userId} FOR UPDATE`
        );
        const cfg = configLock.rows[0];
        if (!cfg) {
          throw new VaultNotConfiguredError();
        }
        if (cfg.vault_id !== input.vaultId) {
          throw new VaultEpochMismatchError();
        }
        if (cfg.verifier_iv === input.iv) {
          throw new IvReuseError();
        }

        const [countRow] = await tx
          .select({ count: sql<number>`COUNT(*)::int` })
          .from(passwordEntries)
          .where(
            and(eq(passwordEntries.userId, userId), eq(passwordEntries.vaultId, input.vaultId))
          );

        if (Number(countRow?.count ?? 0) >= MAX_PASSWORD_ENTRIES_PER_USER) {
          throw new PasswordLimitExceededError();
        }

        const now = new Date();
        try {
          const [inserted] = await tx
            .insert(passwordEntries)
            .values({
              id: input.id,
              userId,
              vaultId: input.vaultId,
              iv: input.iv,
              ciphertext: input.ciphertext,
              version: input.version,
              createdAt: now,
              updatedAt: now,
            })
            .returning();

          if (!inserted) {
            throw new Error('Failed to create encrypted password entry');
          }
          return inserted;
        } catch (err) {
          const pg = getPgErrorInfo(err);
          if (pg.code === '23505') {
            if (pg.constraint === 'uq_password_entries_user_iv') {
              throw new IvReuseError();
            }
            throw new EntryIdConflictError();
          }
          throw err;
        }
      });
    },

    async updateEntry(userId, entryId, input) {
      return db.transaction(async (tx) => {
        const configLock = await tx.execute<{
          user_id: string;
          vault_id: string;
          verifier_iv: string;
        }>(
          sql`SELECT user_id, vault_id, verifier_iv FROM password_vault_configs WHERE user_id = ${userId} FOR UPDATE`
        );
        const cfg = configLock.rows[0];
        if (!cfg) {
          throw new VaultNotConfiguredError();
        }
        if (cfg.vault_id !== input.vaultId) {
          throw new VaultEpochMismatchError();
        }
        if (cfg.verifier_iv === input.iv) {
          throw new IvReuseError();
        }

        const [existing] = await tx
          .select({ id: passwordEntries.id, iv: passwordEntries.iv })
          .from(passwordEntries)
          .where(
            and(
              eq(passwordEntries.id, entryId),
              eq(passwordEntries.userId, userId),
              eq(passwordEntries.vaultId, input.vaultId)
            )
          )
          .limit(1);

        if (!existing) {
          return null;
        }
        if (existing.iv === input.iv) {
          throw new IvReuseError();
        }

        try {
          const [updated] = await tx
            .update(passwordEntries)
            .set({
              iv: input.iv,
              ciphertext: input.ciphertext,
              version: input.version,
              updatedAt: new Date(),
            })
            .where(
              and(
                eq(passwordEntries.id, entryId),
                eq(passwordEntries.userId, userId),
                eq(passwordEntries.vaultId, input.vaultId)
              )
            )
            .returning();

          return updated ?? null;
        } catch (err) {
          const pg = getPgErrorInfo(err);
          if (pg.code === '23505') {
            throw new IvReuseError();
          }
          throw err;
        }
      });
    },

    async deleteEntry(userId, entryId) {
      const deleted = await db
        .delete(passwordEntries)
        .where(and(eq(passwordEntries.id, entryId), eq(passwordEntries.userId, userId)))
        .returning({ id: passwordEntries.id });

      return deleted.length > 0;
    },
  };
}
