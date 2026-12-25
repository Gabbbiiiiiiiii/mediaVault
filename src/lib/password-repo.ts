import { and, desc, eq, isNull, lt, or, sql } from 'drizzle-orm';
import { getDb, type VaultDatabase } from '@/db';
import {
  passwordEntries,
  passwordVaultConfigs,
  passwordVaultPendingSetups,
  passwordVaultRecoveryGrants,
  type PasswordEntryRow,
  type PasswordVaultConfig,
  type PasswordVaultPendingSetup,
} from '@/db/schema';
import {
  MAX_PASSWORD_ENTRIES_PER_USER,
  MAX_PASSWORD_PAGE_SIZE,
  type PasswordCursor,
} from './validation';
import {
  decryptServerSecret,
  verifyDekCommitmentMac,
  verifyRecoveryProofMac,
  verifyTotpCode,
} from './vault-recovery-server';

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

export class VaultNotRecoverableError extends Error {
  constructor() {
    super('This legacy v1 vault does not have non-destructive recovery enabled.');
    this.name = 'VaultNotRecoverableError';
  }
}

export class VaultEpochMismatchError extends Error {
  constructor() {
    super('Password vault was reset or updated on another session. Please refresh and try again.');
    this.name = 'VaultEpochMismatchError';
  }
}

export class PendingSetupExpiredError extends Error {
  constructor() {
    super('Vault setup session expired or was superseded. Please refresh and try again.');
    this.name = 'PendingSetupExpiredError';
  }
}

export class InvalidTotpSetupError extends Error {
  constructor(
    message = 'The 6-digit Microsoft Authenticator code did not match. Check the code and try again.'
  ) {
    super(message);
    this.name = 'InvalidTotpSetupError';
  }
}

export class InvalidRecoveryVerificationError extends Error {
  readonly method: 'question' | 'totp';

  constructor(method: 'question' | 'totp') {
    super(
      method === 'totp'
        ? 'The 6-digit Microsoft Authenticator code did not match or was already used.'
        : 'Incorrect recovery answer. Please check your answer and try again.'
    );
    this.name = 'InvalidRecoveryVerificationError';
    this.method = method;
  }
}

export class InvalidVaultProofError extends Error {
  constructor(
    message = 'Could not verify vault ownership proof. Confirm your current Master Passphrase.'
  ) {
    super(message);
    this.name = 'InvalidVaultProofError';
  }
}

export class RecoveryGrantInvalidError extends Error {
  constructor() {
    super('Recovery session expired or already used. Please verify again.');
    this.name = 'RecoveryGrantInvalidError';
  }
}

export class EntryIdConflictError extends Error {
  constructor() {
    super('Password entry identifier already exists');
    this.name = 'EntryIdConflictError';
  }
}

export class EntryVersionConflictError extends Error {
  readonly serverEntry: PasswordEntryRow;

  constructor(serverEntry: PasswordEntryRow) {
    super('Password entry was updated on another device');
    this.name = 'EntryVersionConflictError';
    this.serverEntry = serverEntry;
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

export type SetupMode = 'setup' | 'upgrade' | 'update_recovery';

export interface PasswordVaultSetupInputV2 {
  enrollmentId: string;
  vaultId: string;
  kdfSalt: string;
  kdfIterations: number;
  verifierIv: string;
  verifierCiphertext: string;
  masterWrappedDek: string;
  masterWrappedDekIv: string;
  dekCommitmentMac: string;
  enableQuestion: boolean;
  recoveryQuestion?: string | null;
  recoverySalt?: string | null;
  recoveryIterations?: number | null;
  recoveryProofMac?: string | null;
  recoveryWrappedDek?: string | null;
  recoveryWrappedDekIv?: string | null;
  enableTotp: boolean;
  totpCode?: string;
  totpWrappedDek?: string | null;
  totpWrappedDekIv?: string | null;
  version: 2;
}

export type RecoveryChallengeInput =
  | {
      method: 'question';
      proofHash: string;
      now: Date;
      grantExpiresAt: Date;
    }
  | {
      method: 'totp';
      totpCode: string;
      now: Date;
      grantExpiresAt: Date;
    };

export type RecoveryChallengeOutput =
  | {
      method: 'question';
      grantId: string;
      vaultId: string;
      recoveryPepper: string;
      recoveryWrappedDek: string;
      recoveryWrappedDekIv: string;
    }
  | {
      method: 'totp';
      grantId: string;
      vaultId: string;
      totpWrapKey: string;
      totpWrappedDek: string;
      totpWrappedDekIv: string;
    };

export interface MasterEnvelopeUpdateInput {
  kdfSalt: string;
  kdfIterations: number;
  verifierIv: string;
  verifierCiphertext: string;
  masterWrappedDek: string;
  masterWrappedDekIv: string;
  dekProof: string;
  now: Date;
}

export interface RecoverySettingsUpdateInput {
  enrollmentId: string;
  vaultId: string;
  dekProof: string;
  enableQuestion: boolean;
  recoveryQuestion?: string | null;
  recoverySalt?: string | null;
  recoveryIterations?: number | null;
  recoveryProofMac?: string | null;
  recoveryWrappedDek?: string | null;
  recoveryWrappedDekIv?: string | null;
  enableTotp: boolean;
  totpCode?: string;
  totpWrappedDek?: string | null;
  totpWrappedDekIv?: string | null;
  now: Date;
}

export interface ReencryptedEntryInput {
  id: string;
  iv: string;
  ciphertext: string;
  version: 2;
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
  expectedIv?: string;
}

export interface PasswordDeleteEpoch {
  vaultId: string;
  version: number;
}

export interface PasswordVaultSnapshot {
  config: PasswordVaultConfig | null;
  entries: PasswordEntryRow[];
  totalCount: number;
  nextCursor: PasswordCursor | null;
}

export interface PasswordRepository {
  getVaultConfig(userId: string): Promise<PasswordVaultConfig | null>;
  getVaultSnapshot(
    userId: string,
    opts?: { limit?: number; cursor?: PasswordCursor | null }
  ): Promise<PasswordVaultSnapshot>;
  upsertPendingSetup(
    userId: string,
    input: {
      enrollmentId: string;
      vaultId: string;
      mode: SetupMode;
      totpSecretEnc: string;
      recoveryPepperEnc: string;
      totpWrapKeyEnc: string;
      expiresAt: Date;
      now: Date;
    }
  ): Promise<PasswordVaultPendingSetup>;
  createVaultConfigV2(
    userId: string,
    input: PasswordVaultSetupInputV2,
    now: Date
  ): Promise<PasswordVaultConfig>;
  executeRecoveryChallenge(
    userId: string,
    input: RecoveryChallengeInput
  ): Promise<RecoveryChallengeOutput>;
  completeRecoveryMasterRotation(
    userId: string,
    grantId: string,
    vaultId: string,
    input: MasterEnvelopeUpdateInput
  ): Promise<PasswordVaultConfig>;
  updateRecoverySettings(
    userId: string,
    input: RecoverySettingsUpdateInput
  ): Promise<PasswordVaultConfig>;
  upgradeVaultV1ToV2(
    userId: string,
    input: PasswordVaultSetupInputV2,
    entries: ReencryptedEntryInput[],
    now: Date
  ): Promise<PasswordVaultConfig>;
  resetVault(userId: string): Promise<void>;
  createEntry(userId: string, input: PasswordEntryCreateInput): Promise<PasswordEntryRow>;
  updateEntry(
    userId: string,
    entryId: string,
    input: PasswordEntryUpdateInput
  ): Promise<PasswordEntryRow | null>;
  deleteEntry(userId: string, entryId: string, epoch?: PasswordDeleteEpoch): Promise<boolean>;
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

function verifyPendingTotp(
  totpSecretEnc: string,
  totpCode: string | undefined,
  ctx: { userId: string; vaultId: string; nowMs: number }
): number {
  const secretBytes = decryptServerSecret(totpSecretEnc, {
    userId: ctx.userId,
    vaultId: ctx.vaultId,
    purpose: 'totp',
  });
  try {
    const check = verifyTotpCode(secretBytes, totpCode ?? '', null, ctx.nowMs);
    if (!check.valid) {
      throw new InvalidTotpSetupError();
    }
    return check.matchedStep;
  } finally {
    secretBytes.fill(0);
  }
}

/**
 * Strictly owner-scoped repository for zero-knowledge encrypted Password Vault records.
 * Every verification, pending-setup consumption, recovery challenge, master rotation, upgrade,
 * and entry write executes atomically inside `FOR UPDATE` transactions keyed on verified `userId`.
 */
export function createPasswordRepo(db: VaultDatabase = getDb()): PasswordRepository {
  return {
    async getVaultConfig(userId) {
      const [row] = await db
        .select()
        .from(passwordVaultConfigs)
        .where(eq(passwordVaultConfigs.userId, userId))
        .limit(1);
      return row ?? null;
    },

    async getVaultSnapshot(userId, opts) {
      const limit = Math.max(
        0,
        Math.min(MAX_PASSWORD_PAGE_SIZE, opts?.limit ?? MAX_PASSWORD_PAGE_SIZE)
      );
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

    async upsertPendingSetup(userId, input) {
      const [row] = await db
        .insert(passwordVaultPendingSetups)
        .values({
          userId,
          enrollmentId: input.enrollmentId,
          vaultId: input.vaultId,
          mode: input.mode,
          totpSecretEnc: input.totpSecretEnc,
          recoveryPepperEnc: input.recoveryPepperEnc,
          totpWrapKeyEnc: input.totpWrapKeyEnc,
          expiresAt: input.expiresAt,
          createdAt: input.now,
        })
        .onConflictDoUpdate({
          target: passwordVaultPendingSetups.userId,
          set: {
            enrollmentId: input.enrollmentId,
            vaultId: input.vaultId,
            mode: input.mode,
            totpSecretEnc: input.totpSecretEnc,
            recoveryPepperEnc: input.recoveryPepperEnc,
            totpWrapKeyEnc: input.totpWrapKeyEnc,
            expiresAt: input.expiresAt,
            createdAt: input.now,
          },
        })
        .returning();

      if (!row) {
        throw new Error('Failed to store pending vault setup');
      }
      return row;
    },

    async createVaultConfigV2(userId, input, now) {
      return db.transaction(async (tx) => {
        // Lock & verify pending setup inside the transaction BEFORE consuming it
        // (so a typo in the 6-digit TOTP code rolls back cleanly without destroying the enrollment!)
        const pendingLock = await tx.execute<{
          enrollment_id: string;
          vault_id: string;
          mode: string;
          totp_secret_enc: string;
          recovery_pepper_enc: string;
          totp_wrap_key_enc: string | null;
          expires_at: Date | string;
        }>(
          sql`SELECT enrollment_id, vault_id, mode, totp_secret_enc, recovery_pepper_enc,
                     totp_wrap_key_enc, expires_at
              FROM password_vault_pending_setups
              WHERE user_id = ${userId}
              FOR UPDATE`
        );
        const pending = pendingLock.rows[0];
        if (
          !pending ||
          pending.enrollment_id !== input.enrollmentId ||
          pending.vault_id !== input.vaultId ||
          pending.mode !== 'setup' ||
          new Date(pending.expires_at).getTime() <= now.getTime()
        ) {
          throw new PendingSetupExpiredError();
        }

        let totpSecretEnc: string | null = null;
        let totpLastUsedStep: number | null = null;
        let totpWrapKeyEnc: string | null = null;
        let totpWrappedDek: string | null = null;
        let totpWrappedDekIv: string | null = null;
        if (input.enableTotp) {
          if (!pending.totp_wrap_key_enc || !input.totpWrappedDek || !input.totpWrappedDekIv) {
            throw new PendingSetupExpiredError();
          }
          totpLastUsedStep = verifyPendingTotp(pending.totp_secret_enc, input.totpCode, {
            userId,
            vaultId: input.vaultId,
            nowMs: now.getTime(),
          });
          totpSecretEnc = pending.totp_secret_enc;
          totpWrapKeyEnc = pending.totp_wrap_key_enc;
          totpWrappedDek = input.totpWrappedDek;
          totpWrappedDekIv = input.totpWrappedDekIv;
        }

        const [inserted] = await tx
          .insert(passwordVaultConfigs)
          .values({
            userId,
            vaultId: input.vaultId,
            kdfSalt: input.kdfSalt,
            kdfIterations: input.kdfIterations,
            verifierIv: input.verifierIv,
            verifierCiphertext: input.verifierCiphertext,
            masterWrappedDek: input.masterWrappedDek,
            masterWrappedDekIv: input.masterWrappedDekIv,
            dekCommitmentMac: input.dekCommitmentMac,
            recoveryQuestion: input.enableQuestion ? (input.recoveryQuestion ?? null) : null,
            recoverySalt: input.enableQuestion ? (input.recoverySalt ?? null) : null,
            recoveryIterations: input.enableQuestion ? (input.recoveryIterations ?? null) : null,
            recoveryProofMac: input.enableQuestion ? (input.recoveryProofMac ?? null) : null,
            recoveryPepperEnc: input.enableQuestion ? pending.recovery_pepper_enc : null,
            recoveryWrappedDek: input.enableQuestion ? (input.recoveryWrappedDek ?? null) : null,
            recoveryWrappedDekIv: input.enableQuestion ? (input.recoveryWrappedDekIv ?? null) : null,
            totpEnabled: input.enableTotp,
            totpSecretEnc,
            totpLastUsedStep,
            totpWrapKeyEnc,
            totpWrappedDek,
            totpWrappedDekIv,
            version: 2,
            createdAt: now,
            updatedAt: now,
          })
          .onConflictDoNothing({ target: passwordVaultConfigs.userId })
          .returning();

        if (!inserted) {
          throw new VaultAlreadyConfiguredError();
        }

        await tx
          .delete(passwordVaultPendingSetups)
          .where(
            and(
              eq(passwordVaultPendingSetups.userId, userId),
              eq(passwordVaultPendingSetups.enrollmentId, input.enrollmentId)
            )
          );

        return inserted;
      });
    },

    async executeRecoveryChallenge(userId, input) {
      return db.transaction(async (tx) => {
        // Lock the authoritative vault config row FOR UPDATE so concurrent recovery settings
        // changes or TOTP replay attempts can NEVER race.
        const lock = await tx.execute<{
          user_id: string;
          vault_id: string;
          version: number;
          recovery_proof_mac: string | null;
          recovery_pepper_enc: string | null;
          recovery_wrapped_dek: string | null;
          recovery_wrapped_dek_iv: string | null;
          totp_enabled: boolean;
          totp_secret_enc: string | null;
          totp_last_used_step: string | number | null;
          totp_wrap_key_enc: string | null;
          totp_wrapped_dek: string | null;
          totp_wrapped_dek_iv: string | null;
        }>(
          sql`SELECT user_id, vault_id, version, recovery_proof_mac, recovery_pepper_enc,
                     recovery_wrapped_dek, recovery_wrapped_dek_iv, totp_enabled,
                     totp_secret_enc, totp_last_used_step, totp_wrap_key_enc,
                     totp_wrapped_dek, totp_wrapped_dek_iv
              FROM password_vault_configs
              WHERE user_id = ${userId}
              FOR UPDATE`
        );
        const cfg = lock.rows[0];
        if (!cfg) {
          throw new VaultNotConfiguredError();
        }
        if (cfg.version < 2) {
          throw new VaultNotRecoverableError();
        }

        if (input.method === 'question') {
          if (
            !cfg.recovery_proof_mac ||
            !cfg.recovery_pepper_enc ||
            !cfg.recovery_wrapped_dek ||
            !cfg.recovery_wrapped_dek_iv
          ) {
            throw new VaultNotRecoverableError();
          }

          const proofOk = verifyRecoveryProofMac(input.proofHash, cfg.recovery_proof_mac, {
            userId,
            vaultId: cfg.vault_id,
          });
          if (!proofOk) {
            throw new InvalidRecoveryVerificationError('question');
          }

          await tx
            .delete(passwordVaultRecoveryGrants)
            .where(eq(passwordVaultRecoveryGrants.userId, userId));

          const [grant] = await tx
            .insert(passwordVaultRecoveryGrants)
            .values({
              userId,
              vaultId: cfg.vault_id,
              expiresAt: input.grantExpiresAt,
              createdAt: input.now,
            })
            .returning({ grantId: passwordVaultRecoveryGrants.grantId });

          if (!grant) {
            throw new Error('Failed to issue recovery grant');
          }

          const pepperBuf = decryptServerSecret(cfg.recovery_pepper_enc, {
            userId,
            vaultId: cfg.vault_id,
            purpose: 'pepper',
          });
          let recoveryPepper: string;
          try {
            recoveryPepper = pepperBuf.toString('base64');
          } finally {
            pepperBuf.fill(0);
          }

          return {
            method: 'question',
            grantId: grant.grantId,
            vaultId: cfg.vault_id,
            recoveryPepper,
            recoveryWrappedDek: cfg.recovery_wrapped_dek,
            recoveryWrappedDekIv: cfg.recovery_wrapped_dek_iv,
          };
        }

        // Independent Option 2: Standalone Microsoft Authenticator recovery
        if (
          !cfg.totp_enabled ||
          !cfg.totp_secret_enc ||
          !cfg.totp_wrap_key_enc ||
          !cfg.totp_wrapped_dek ||
          !cfg.totp_wrapped_dek_iv
        ) {
          throw new VaultNotRecoverableError();
        }

        const secretBytes = decryptServerSecret(cfg.totp_secret_enc, {
          userId,
          vaultId: cfg.vault_id,
          purpose: 'totp',
        });
        let matchedStep: number;
        try {
          const prevStep =
            cfg.totp_last_used_step === null ? null : Number(cfg.totp_last_used_step);
          const check = verifyTotpCode(
            secretBytes,
            input.totpCode,
            prevStep,
            input.now.getTime()
          );
          if (!check.valid) {
            throw new InvalidRecoveryVerificationError('totp');
          }
          matchedStep = check.matchedStep;
        } finally {
          secretBytes.fill(0);
        }

        await tx
          .update(passwordVaultConfigs)
          .set({ totpLastUsedStep: matchedStep })
          .where(eq(passwordVaultConfigs.userId, userId));

        await tx
          .delete(passwordVaultRecoveryGrants)
          .where(eq(passwordVaultRecoveryGrants.userId, userId));

        const [grant] = await tx
          .insert(passwordVaultRecoveryGrants)
          .values({
            userId,
            vaultId: cfg.vault_id,
            expiresAt: input.grantExpiresAt,
            createdAt: input.now,
          })
          .returning({ grantId: passwordVaultRecoveryGrants.grantId });

        if (!grant) {
          throw new Error('Failed to issue recovery grant');
        }

        const wrapKeyBuf = decryptServerSecret(cfg.totp_wrap_key_enc, {
          userId,
          vaultId: cfg.vault_id,
          purpose: 'totp-wrap',
        });
        let totpWrapKey: string;
        try {
          totpWrapKey = wrapKeyBuf.toString('base64');
        } finally {
          wrapKeyBuf.fill(0);
        }

        return {
          method: 'totp',
          grantId: grant.grantId,
          vaultId: cfg.vault_id,
          totpWrapKey,
          totpWrappedDek: cfg.totp_wrapped_dek,
          totpWrappedDekIv: cfg.totp_wrapped_dek_iv,
        };
      });
    },

    async completeRecoveryMasterRotation(userId, grantId, vaultId, input) {
      return db.transaction(async (tx) => {
        const lock = await tx.execute<{
          user_id: string;
          vault_id: string;
          version: number;
          verifier_iv: string;
          dek_commitment_mac: string | null;
        }>(
          sql`SELECT user_id, vault_id, version, verifier_iv, dek_commitment_mac
              FROM password_vault_configs
              WHERE user_id = ${userId}
              FOR UPDATE`
        );
        const cfg = lock.rows[0];
        if (!cfg) {
          throw new VaultNotConfiguredError();
        }
        if (cfg.vault_id !== vaultId || cfg.version !== 2) {
          throw new VaultEpochMismatchError();
        }

        // 1. Atomically consume single-use, owner-scoped, unexpired recovery grant FIRST
        const consumed = await tx
          .update(passwordVaultRecoveryGrants)
          .set({ usedAt: input.now })
          .where(
            and(
              eq(passwordVaultRecoveryGrants.grantId, grantId),
              eq(passwordVaultRecoveryGrants.userId, userId),
              eq(passwordVaultRecoveryGrants.vaultId, vaultId),
              isNull(passwordVaultRecoveryGrants.usedAt),
              sql`${passwordVaultRecoveryGrants.expiresAt} > ${input.now}`
            )
          )
          .returning({ grantId: passwordVaultRecoveryGrants.grantId });

        if (consumed.length === 0) {
          throw new RecoveryGrantInvalidError();
        }

        // 2. Verify caller actually unwrapped the genuine Vault DEK (rolls back grant if invalid)
        if (
          !cfg.dek_commitment_mac ||
          !verifyDekCommitmentMac(input.dekProof, cfg.dek_commitment_mac, { userId, vaultId })
        ) {
          throw new InvalidVaultProofError();
        }

        // 3. Reject AES-GCM IV reuse under the active DEK (rolls back grant if invalid)
        if (input.verifierIv === cfg.verifier_iv) {
          throw new IvReuseError();
        }
        const collidingEntry = await tx
          .select({ id: passwordEntries.id })
          .from(passwordEntries)
          .where(
            and(
              eq(passwordEntries.userId, userId),
              eq(passwordEntries.iv, input.verifierIv)
            )
          )
          .limit(1);
        if (collidingEntry.length > 0) {
          throw new IvReuseError();
        }

        // Rotate ONLY the Master Passphrase envelope + verifier — NEVER delete password_entries!
        const [updated] = await tx
          .update(passwordVaultConfigs)
          .set({
            kdfSalt: input.kdfSalt,
            kdfIterations: input.kdfIterations,
            verifierIv: input.verifierIv,
            verifierCiphertext: input.verifierCiphertext,
            masterWrappedDek: input.masterWrappedDek,
            masterWrappedDekIv: input.masterWrappedDekIv,
            updatedAt: input.now,
          })
          .where(eq(passwordVaultConfigs.userId, userId))
          .returning();

        if (!updated) {
          throw new VaultNotConfiguredError();
        }
        return updated;
      });
    },

    async updateRecoverySettings(userId, input) {
      return db.transaction(async (tx) => {
        const lock = await tx.execute<{
          user_id: string;
          vault_id: string;
          version: number;
          dek_commitment_mac: string | null;
        }>(
          sql`SELECT user_id, vault_id, version, dek_commitment_mac
              FROM password_vault_configs
              WHERE user_id = ${userId}
              FOR UPDATE`
        );
        const cfg = lock.rows[0];
        if (!cfg) {
          throw new VaultNotConfiguredError();
        }
        if (cfg.vault_id !== input.vaultId || cfg.version !== 2) {
          throw new VaultEpochMismatchError();
        }

        // 1. Require genuine Vault DEK ownership proof (Master Passphrase unlocked)
        if (
          !cfg.dek_commitment_mac ||
          !verifyDekCommitmentMac(input.dekProof, cfg.dek_commitment_mac, {
            userId,
            vaultId: input.vaultId,
          })
        ) {
          throw new InvalidVaultProofError();
        }

        // 2. Lock & verify matching pending enrollment (by enrollmentId + vaultId + mode)
        const pendingLock = await tx.execute<{
          enrollment_id: string;
          vault_id: string;
          mode: string;
          totp_secret_enc: string;
          recovery_pepper_enc: string;
          totp_wrap_key_enc: string | null;
          expires_at: Date | string;
        }>(
          sql`SELECT enrollment_id, vault_id, mode, totp_secret_enc, recovery_pepper_enc,
                     totp_wrap_key_enc, expires_at
              FROM password_vault_pending_setups
              WHERE user_id = ${userId}
              FOR UPDATE`
        );
        const pending = pendingLock.rows[0];
        if (
          !pending ||
          pending.enrollment_id !== input.enrollmentId ||
          pending.vault_id !== input.vaultId ||
          pending.mode !== 'update_recovery' ||
          new Date(pending.expires_at).getTime() <= input.now.getTime()
        ) {
          throw new PendingSetupExpiredError();
        }

        let newTotpSecretEnc: string | null = null;
        let newTotpLastUsedStep: number | null = null;
        let newTotpWrapKeyEnc: string | null = null;
        let newTotpWrappedDek: string | null = null;
        let newTotpWrappedDekIv: string | null = null;
        if (input.enableTotp) {
          if (!pending.totp_wrap_key_enc || !input.totpWrappedDek || !input.totpWrappedDekIv) {
            throw new PendingSetupExpiredError();
          }
          newTotpLastUsedStep = verifyPendingTotp(pending.totp_secret_enc, input.totpCode, {
            userId,
            vaultId: input.vaultId,
            nowMs: input.now.getTime(),
          });
          newTotpSecretEnc = pending.totp_secret_enc;
          newTotpWrapKeyEnc = pending.totp_wrap_key_enc;
          newTotpWrappedDek = input.totpWrappedDek;
          newTotpWrappedDekIv = input.totpWrappedDekIv;
        }

        await tx
          .delete(passwordVaultPendingSetups)
          .where(
            and(
              eq(passwordVaultPendingSetups.userId, userId),
              eq(passwordVaultPendingSetups.enrollmentId, input.enrollmentId)
            )
          );
        await tx
          .delete(passwordVaultRecoveryGrants)
          .where(eq(passwordVaultRecoveryGrants.userId, userId));

        const [updated] = await tx
          .update(passwordVaultConfigs)
          .set({
            recoveryQuestion: input.enableQuestion ? (input.recoveryQuestion ?? null) : null,
            recoverySalt: input.enableQuestion ? (input.recoverySalt ?? null) : null,
            recoveryIterations: input.enableQuestion ? (input.recoveryIterations ?? null) : null,
            recoveryProofMac: input.enableQuestion ? (input.recoveryProofMac ?? null) : null,
            recoveryPepperEnc: input.enableQuestion ? pending.recovery_pepper_enc : null,
            recoveryWrappedDek: input.enableQuestion ? (input.recoveryWrappedDek ?? null) : null,
            recoveryWrappedDekIv: input.enableQuestion ? (input.recoveryWrappedDekIv ?? null) : null,
            totpEnabled: input.enableTotp,
            totpSecretEnc: newTotpSecretEnc,
            totpLastUsedStep: newTotpLastUsedStep,
            totpWrapKeyEnc: newTotpWrapKeyEnc,
            totpWrappedDek: newTotpWrappedDek,
            totpWrappedDekIv: newTotpWrappedDekIv,
            updatedAt: input.now,
          })
          .where(eq(passwordVaultConfigs.userId, userId))
          .returning();

        if (!updated) {
          throw new VaultNotConfiguredError();
        }
        return updated;
      });
    },

    async upgradeVaultV1ToV2(userId, input, entries, now) {
      return db.transaction(async (tx) => {
        const lock = await tx.execute<{ user_id: string; vault_id: string; version: number }>(
          sql`SELECT user_id, vault_id, version FROM password_vault_configs WHERE user_id = ${userId} FOR UPDATE`
        );
        const cfg = lock.rows[0];
        if (!cfg) {
          throw new VaultNotConfiguredError();
        }
        if (cfg.vault_id !== input.vaultId) {
          throw new VaultEpochMismatchError();
        }
        if (cfg.version !== 1) {
          throw new VaultAlreadyConfiguredError();
        }

        const pendingLock = await tx.execute<{
          enrollment_id: string;
          vault_id: string;
          mode: string;
          totp_secret_enc: string;
          recovery_pepper_enc: string;
          totp_wrap_key_enc: string | null;
          expires_at: Date | string;
        }>(
          sql`SELECT enrollment_id, vault_id, mode, totp_secret_enc, recovery_pepper_enc,
                     totp_wrap_key_enc, expires_at
              FROM password_vault_pending_setups
              WHERE user_id = ${userId}
              FOR UPDATE`
        );
        const pending = pendingLock.rows[0];
        if (
          !pending ||
          pending.enrollment_id !== input.enrollmentId ||
          pending.vault_id !== input.vaultId ||
          pending.mode !== 'upgrade' ||
          new Date(pending.expires_at).getTime() <= now.getTime()
        ) {
          throw new PendingSetupExpiredError();
        }

        let totpSecretEnc: string | null = null;
        let totpLastUsedStep: number | null = null;
        let totpWrapKeyEnc: string | null = null;
        let totpWrappedDek: string | null = null;
        let totpWrappedDekIv: string | null = null;
        if (input.enableTotp) {
          if (!pending.totp_wrap_key_enc || !input.totpWrappedDek || !input.totpWrappedDekIv) {
            throw new PendingSetupExpiredError();
          }
          totpLastUsedStep = verifyPendingTotp(pending.totp_secret_enc, input.totpCode, {
            userId,
            vaultId: input.vaultId,
            nowMs: now.getTime(),
          });
          totpSecretEnc = pending.totp_secret_enc;
          totpWrapKeyEnc = pending.totp_wrap_key_enc;
          totpWrappedDek = input.totpWrappedDek;
          totpWrappedDekIv = input.totpWrappedDekIv;
        }

        // Verify caller provided re-encrypted ciphertexts for every existing entry with unique IVs
        const existingRows = await tx
          .select({ id: passwordEntries.id })
          .from(passwordEntries)
          .where(
            and(
              eq(passwordEntries.userId, userId),
              eq(passwordEntries.vaultId, input.vaultId)
            )
          );
        const existingIds = new Set(existingRows.map((r) => r.id));
        const incomingIds = new Set(entries.map((e) => e.id));
        if (existingIds.size !== incomingIds.size || entries.length !== existingIds.size) {
          throw new VaultEpochMismatchError();
        }
        const seenIvs = new Set<string>([input.verifierIv]);
        for (const entry of entries) {
          if (!existingIds.has(entry.id)) {
            throw new VaultEpochMismatchError();
          }
          if (seenIvs.has(entry.iv)) {
            throw new IvReuseError();
          }
          seenIvs.add(entry.iv);
        }

        // Single batched parameterized SQL UPDATE preserving each entry's original updated_at sort order
        if (entries.length > 0) {
          try {
            const valuesSql = sql.join(
              entries.map((e) => sql`(${e.id}::uuid, ${e.iv}::text, ${e.ciphertext}::text)`),
              sql`, `
            );
            await tx.execute(
              sql`UPDATE password_entries AS e
                  SET iv = v.iv, ciphertext = v.ciphertext, version = 2
                  FROM (VALUES ${valuesSql}) AS v(id, iv, ciphertext)
                  WHERE e.id = v.id AND e.user_id = ${userId} AND e.vault_id = ${input.vaultId}`
            );
          } catch (err) {
            const pg = getPgErrorInfo(err);
            if (pg.code === '23505') {
              throw new IvReuseError();
            }
            throw err;
          }
        }

        await tx
          .delete(passwordVaultPendingSetups)
          .where(
            and(
              eq(passwordVaultPendingSetups.userId, userId),
              eq(passwordVaultPendingSetups.enrollmentId, input.enrollmentId)
            )
          );

        const [updated] = await tx
          .update(passwordVaultConfigs)
          .set({
            kdfSalt: input.kdfSalt,
            kdfIterations: input.kdfIterations,
            verifierIv: input.verifierIv,
            verifierCiphertext: input.verifierCiphertext,
            masterWrappedDek: input.masterWrappedDek,
            masterWrappedDekIv: input.masterWrappedDekIv,
            dekCommitmentMac: input.dekCommitmentMac,
            recoveryQuestion: input.enableQuestion ? (input.recoveryQuestion ?? null) : null,
            recoverySalt: input.enableQuestion ? (input.recoverySalt ?? null) : null,
            recoveryIterations: input.enableQuestion ? (input.recoveryIterations ?? null) : null,
            recoveryProofMac: input.enableQuestion ? (input.recoveryProofMac ?? null) : null,
            recoveryPepperEnc: input.enableQuestion ? pending.recovery_pepper_enc : null,
            recoveryWrappedDek: input.enableQuestion ? (input.recoveryWrappedDek ?? null) : null,
            recoveryWrappedDekIv: input.enableQuestion ? (input.recoveryWrappedDekIv ?? null) : null,
            totpEnabled: input.enableTotp,
            totpSecretEnc,
            totpLastUsedStep,
            totpWrapKeyEnc,
            totpWrappedDek,
            totpWrappedDekIv,
            version: 2,
            updatedAt: now,
          })
          .where(eq(passwordVaultConfigs.userId, userId))
          .returning();

        if (!updated) {
          throw new VaultNotConfiguredError();
        }
        return updated;
      });
    },

    async resetVault(userId) {
      await db.transaction(async (tx) => {
        await tx.execute(
          sql`SELECT user_id FROM password_vault_configs WHERE user_id = ${userId} FOR UPDATE`
        );
        await tx
          .delete(passwordVaultPendingSetups)
          .where(eq(passwordVaultPendingSetups.userId, userId));
        await tx.delete(passwordVaultConfigs).where(eq(passwordVaultConfigs.userId, userId));
      });
    },

    async createEntry(userId, input) {
      return db.transaction(async (tx) => {
        const configLock = await tx.execute<{
          user_id: string;
          vault_id: string;
          verifier_iv: string;
          version: number;
        }>(
          sql`SELECT user_id, vault_id, verifier_iv, version FROM password_vault_configs WHERE user_id = ${userId} FOR UPDATE`
        );
        const cfg = configLock.rows[0];
        if (!cfg) {
          throw new VaultNotConfiguredError();
        }
        if (cfg.vault_id !== input.vaultId || cfg.version !== input.version) {
          throw new VaultEpochMismatchError();
        }
        if (cfg.verifier_iv === input.iv) {
          throw new IvReuseError();
        }

        // Idempotent retry support: if a dropped-response POST already landed with identical ciphertext+IV
        const [existingById] = await tx
          .select()
          .from(passwordEntries)
          .where(
            and(
              eq(passwordEntries.id, input.id),
              eq(passwordEntries.userId, userId),
              eq(passwordEntries.vaultId, input.vaultId)
            )
          )
          .limit(1);

        if (existingById) {
          if (
            existingById.iv === input.iv &&
            existingById.ciphertext === input.ciphertext &&
            existingById.version === input.version
          ) {
            return existingById;
          }
          if (existingById.iv === input.iv) {
            throw new IvReuseError();
          }
          throw new EntryIdConflictError();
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
          version: number;
        }>(
          sql`SELECT user_id, vault_id, verifier_iv, version FROM password_vault_configs WHERE user_id = ${userId} FOR UPDATE`
        );
        const cfg = configLock.rows[0];
        if (!cfg) {
          throw new VaultNotConfiguredError();
        }
        if (cfg.vault_id !== input.vaultId || cfg.version !== input.version) {
          throw new VaultEpochMismatchError();
        }
        if (cfg.verifier_iv === input.iv) {
          throw new IvReuseError();
        }

        const [existing] = await tx
          .select()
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
        // Idempotent retry support: identical encrypted payload after dropped HTTP response
        if (
          existing.iv === input.iv &&
          existing.ciphertext === input.ciphertext &&
          existing.version === input.version
        ) {
          return existing;
        }
        if (existing.iv === input.iv) {
          throw new IvReuseError();
        }
        if (input.expectedIv && existing.iv !== input.expectedIv) {
          throw new EntryVersionConflictError(existing);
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

    async deleteEntry(userId, entryId, epoch) {
      if (epoch) {
        return db.transaction(async (tx) => {
          const configLock = await tx.execute<{
            user_id: string;
            vault_id: string;
            version: number;
          }>(
            sql`SELECT user_id, vault_id, version FROM password_vault_configs WHERE user_id = ${userId} FOR UPDATE`
          );
          const cfg = configLock.rows[0];
          if (!cfg) {
            throw new VaultNotConfiguredError();
          }
          if (cfg.vault_id !== epoch.vaultId || cfg.version !== epoch.version) {
            throw new VaultEpochMismatchError();
          }

          const deleted = await tx
            .delete(passwordEntries)
            .where(
              and(
                eq(passwordEntries.id, entryId),
                eq(passwordEntries.userId, userId),
                eq(passwordEntries.vaultId, epoch.vaultId)
              )
            )
            .returning({ id: passwordEntries.id });

          return deleted.length > 0;
        });
      }

      const deleted = await db
        .delete(passwordEntries)
        .where(and(eq(passwordEntries.id, entryId), eq(passwordEntries.userId, userId)))
        .returning({ id: passwordEntries.id });

      return deleted.length > 0;
    },
  };
}
