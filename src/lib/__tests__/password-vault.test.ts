import crypto from 'node:crypto';
import { NextRequest } from 'next/server';
import { beforeEach, describe, expect, it } from 'vitest';
import type {
  PasswordEntryRow,
  PasswordVaultConfig,
  PasswordVaultPendingSetup,
  PasswordVaultRecoveryGrant,
} from '@/db/schema';
import { AuthError, type TokenVerifier } from '../auth';
import { getTrustedClientIp } from '../http';
import {
  handleCreatePasswordEntry,
  handleDeletePasswordEntry,
  handleGetRecoveryMeta,
  handleInitPasswordSetup,
  handleListPasswords,
  handleRecoveryChallenge,
  handleRecoveryComplete,
  handleResetPasswordVault,
  handleSetupPasswordVault,
  handleUpdatePasswordEntry,
  handleUpdateRecoverySettings,
  handleUpgradeVaultV1ToV2,
  type PasswordHandlerDeps,
} from '../password-handlers';
import {
  EntryIdConflictError,
  InvalidRecoveryVerificationError,
  InvalidTotpSetupError,
  InvalidVaultProofError,
  IvReuseError,
  PasswordLimitExceededError,
  PendingSetupExpiredError,
  RecoveryGrantInvalidError,
  VaultAlreadyConfiguredError,
  VaultEpochMismatchError,
  VaultNotConfiguredError,
  VaultNotRecoverableError,
  type PasswordRepository,
} from '../password-repo';
import { resetDevRateLimits } from '../rate-limit';
import { passwordEntryCreateSchema } from '../validation';
import {
  base64ToBytes,
  bytesToBase64,
  createVaultAccountId,
  decryptPasswordEntry,
  deriveRecoveryMaterial,
  encryptPasswordEntry,
  generateStrongPassword,
  getEntryAccounts,
  initializeVaultCrypto,
  initializeVaultV2,
  MAX_ACCOUNTS_PER_ENTRY,
  MIN_KDF_ITERATIONS,
  normalizeRecoveryAnswer,
  recoverAndRewrapVaultV2,
  recoverWithTotpAndRewrapVaultV2,
  rewrapRecoveryEnvelopeV2,
  sanitizeExternalHttpUrl,
  unlockVaultCrypto,
} from '../vault-crypto';
import {
  computeTotpCodeForStep,
  decodeBase32,
  decryptServerSecret,
  encodeBase32,
  verifyDekCommitmentMac,
  verifyRecoveryProofMac,
  verifyTotpCode,
} from '../vault-recovery-server';

const TOKEN_A = 'pwtokenaliceaaaaaaaa.bbbbbbbbbbbbbbbbbbbb.cccccccccccccccccccc';
const TOKEN_A_STALE = 'pwtokenalicestaleaaa.bbbbbbbbbbbbbbbbbbbb.cccccccccccccccccccc';
const TOKEN_B = 'pwtokenbobbbbbbbbbbb.eeeeeeeeeeeeeeeeeeee.ffffffffffffffffffff';
const TOKEN_ADMIN = 'pwtokenadminaaaaaaaa.bbbbbbbbbbbbbbbbbbbb.cccccccccccccccccccc';

function makeVerifier(nowMs: () => number): TokenVerifier {
  return async (token) => {
    const nowSec = Math.floor(nowMs() / 1000);
    if (token === TOKEN_A) {
      return { uid: 'user_alice', email: 'alice@example.com', isAdmin: false, authTime: nowSec - 60 };
    }
    if (token === TOKEN_A_STALE) {
      return {
        uid: 'user_alice',
        email: 'alice@example.com',
        isAdmin: false,
        authTime: nowSec - 3600,
      };
    }
    if (token === TOKEN_B) {
      return { uid: 'user_bob', email: 'bob@example.com', isAdmin: false, authTime: nowSec - 60 };
    }
    if (token === TOKEN_ADMIN) {
      return { uid: 'uid_admin', email: 'admin@example.com', isAdmin: true, authTime: nowSec - 60 };
    }
    throw new AuthError('Invalid token');
  };
}

function createPasswordHarness(maxEntries = 500, nowRef = { value: Date.now() }) {
  const configs = new Map<string, PasswordVaultConfig>();
  const pendingSetups = new Map<string, PasswordVaultPendingSetup>();
  const recoveryGrants = new Map<string, PasswordVaultRecoveryGrant>();
  const entries = new Map<string, PasswordEntryRow>();
  let tick = nowRef.value;

  const repo: PasswordRepository = {
    async getVaultConfig(userId) {
      return configs.get(userId) ?? null;
    },

    async getVaultSnapshot(userId, opts) {
      const cfg = configs.get(userId) ?? null;
      if (!cfg) {
        return { config: null, entries: [], totalCount: 0, nextCursor: null };
      }

      const owned = Array.from(entries.values())
        .filter((e) => e.userId === userId && e.vaultId === cfg.vaultId)
        .sort((a, b) => {
          const diff = b.updatedAt.getTime() - a.updatedAt.getTime();
          return diff !== 0 ? diff : b.id.localeCompare(a.id);
        });

      const limit = opts?.limit ?? 100;
      if (limit === 0) {
        return { config: cfg, entries: [], totalCount: owned.length, nextCursor: null };
      }

      let filtered = owned;
      if (opts?.cursor) {
        const cursorTime = new Date(opts.cursor.updatedAt).getTime();
        const cursorId = opts.cursor.id;
        filtered = owned.filter(
          (row) =>
            row.updatedAt.getTime() < cursorTime ||
            (row.updatedAt.getTime() === cursorTime && row.id < cursorId)
        );
      }

      const page = filtered.slice(0, limit);
      const hasMore = filtered.length > limit;
      const last = page[page.length - 1];
      return {
        config: cfg,
        entries: page,
        totalCount: owned.length,
        nextCursor:
          hasMore && last
            ? { updatedAt: last.updatedAt.toISOString(), id: last.id }
            : null,
      };
    },

    async upsertPendingSetup(userId, input) {
      const row: PasswordVaultPendingSetup = {
        userId,
        enrollmentId: input.enrollmentId,
        vaultId: input.vaultId,
        mode: input.mode,
        totpSecretEnc: input.totpSecretEnc,
        recoveryPepperEnc: input.recoveryPepperEnc,
        totpWrapKeyEnc: input.totpWrapKeyEnc,
        expiresAt: input.expiresAt,
        createdAt: input.now,
      };
      pendingSetups.set(userId, row);
      return row;
    },

    async createVaultConfigV2(userId, input, now) {
      const pending = pendingSetups.get(userId);
      if (
        !pending ||
        pending.enrollmentId !== input.enrollmentId ||
        pending.vaultId !== input.vaultId ||
        pending.mode !== 'setup' ||
        pending.expiresAt.getTime() <= now.getTime()
      ) {
        throw new PendingSetupExpiredError();
      }

      let totpSecretEnc: string | null = null;
      let totpLastUsedStep: number | null = null;
      let totpWrapKeyEnc: string | null = null;
      let totpWrappedDek: string | null = null;
      let totpWrappedDekIv: string | null = null;
      if (input.enableTotp) {
        if (!pending.totpWrapKeyEnc || !input.totpWrappedDek || !input.totpWrappedDekIv) {
          throw new PendingSetupExpiredError();
        }
        const secretBytes = decryptServerSecret(pending.totpSecretEnc, {
          userId,
          vaultId: input.vaultId,
          purpose: 'totp',
        });
        try {
          const check = verifyTotpCode(secretBytes, input.totpCode ?? '', null, now.getTime());
          if (!check.valid) throw new InvalidTotpSetupError();
          totpSecretEnc = pending.totpSecretEnc;
          totpLastUsedStep = check.matchedStep;
          totpWrapKeyEnc = pending.totpWrapKeyEnc;
          totpWrappedDek = input.totpWrappedDek;
          totpWrappedDekIv = input.totpWrappedDekIv;
        } finally {
          secretBytes.fill(0);
        }
      }

      if (configs.has(userId)) throw new VaultAlreadyConfiguredError();
      pendingSetups.delete(userId);

      const row: PasswordVaultConfig = {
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
        recoveryPepperEnc: input.enableQuestion ? pending.recoveryPepperEnc : null,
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
      };
      configs.set(userId, row);
      return row;
    },

    async executeRecoveryChallenge(userId, input) {
      const cfg = configs.get(userId);
      if (!cfg) throw new VaultNotConfiguredError();
      if (cfg.version < 2) throw new VaultNotRecoverableError();

      if (input.method === 'question') {
        if (
          !cfg.recoveryProofMac ||
          !cfg.recoveryPepperEnc ||
          !cfg.recoveryWrappedDek ||
          !cfg.recoveryWrappedDekIv
        ) {
          throw new VaultNotRecoverableError();
        }
        const proofOk = verifyRecoveryProofMac(input.proofHash, cfg.recoveryProofMac, {
          userId,
          vaultId: cfg.vaultId,
        });
        if (!proofOk) {
          throw new InvalidRecoveryVerificationError('question');
        }

        for (const [gid, g] of recoveryGrants.entries()) {
          if (g.userId === userId) recoveryGrants.delete(gid);
        }
        const grantId = crypto.randomUUID();
        recoveryGrants.set(grantId, {
          grantId,
          userId,
          vaultId: cfg.vaultId,
          expiresAt: input.grantExpiresAt,
          usedAt: null,
          createdAt: input.now,
        });

        const pepperBuf = decryptServerSecret(cfg.recoveryPepperEnc, {
          userId,
          vaultId: cfg.vaultId,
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
          grantId,
          vaultId: cfg.vaultId,
          recoveryPepper,
          recoveryWrappedDek: cfg.recoveryWrappedDek,
          recoveryWrappedDekIv: cfg.recoveryWrappedDekIv,
        };
      }

      if (
        !cfg.totpEnabled ||
        !cfg.totpSecretEnc ||
        !cfg.totpWrapKeyEnc ||
        !cfg.totpWrappedDek ||
        !cfg.totpWrappedDekIv
      ) {
        throw new VaultNotRecoverableError();
      }
      const secretBytes = decryptServerSecret(cfg.totpSecretEnc, {
        userId,
        vaultId: cfg.vaultId,
        purpose: 'totp',
      });
      let matchedStep: number;
      try {
        const check = verifyTotpCode(
          secretBytes,
          input.totpCode,
          cfg.totpLastUsedStep ?? null,
          input.now.getTime()
        );
        if (!check.valid) throw new InvalidRecoveryVerificationError('totp');
        matchedStep = check.matchedStep;
      } finally {
        secretBytes.fill(0);
      }

      cfg.totpLastUsedStep = matchedStep;
      for (const [gid, g] of recoveryGrants.entries()) {
        if (g.userId === userId) recoveryGrants.delete(gid);
      }
      const grantId = crypto.randomUUID();
      recoveryGrants.set(grantId, {
        grantId,
        userId,
        vaultId: cfg.vaultId,
        expiresAt: input.grantExpiresAt,
        usedAt: null,
        createdAt: input.now,
      });

      const wrapKeyBuf = decryptServerSecret(cfg.totpWrapKeyEnc, {
        userId,
        vaultId: cfg.vaultId,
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
        grantId,
        vaultId: cfg.vaultId,
        totpWrapKey,
        totpWrappedDek: cfg.totpWrappedDek,
        totpWrappedDekIv: cfg.totpWrappedDekIv,
      };
    },

    async completeRecoveryMasterRotation(userId, grantId, vaultId, input) {
      const cfg = configs.get(userId);
      if (!cfg) throw new VaultNotConfiguredError();
      if (cfg.vaultId !== vaultId || cfg.version !== 2) throw new VaultEpochMismatchError();
      const grant = recoveryGrants.get(grantId);
      if (
        !grant ||
        grant.userId !== userId ||
        grant.vaultId !== vaultId ||
        grant.usedAt !== null ||
        grant.expiresAt.getTime() <= input.now.getTime()
      ) {
        throw new RecoveryGrantInvalidError();
      }
      if (
        !cfg.dekCommitmentMac ||
        !verifyDekCommitmentMac(input.dekProof, cfg.dekCommitmentMac, { userId, vaultId })
      ) {
        throw new InvalidVaultProofError();
      }
      if (input.verifierIv === cfg.verifierIv) throw new IvReuseError();
      for (const e of entries.values()) {
        if (e.userId === userId && e.iv === input.verifierIv) throw new IvReuseError();
      }
      grant.usedAt = input.now;

      const updated: PasswordVaultConfig = {
        ...cfg,
        kdfSalt: input.kdfSalt,
        kdfIterations: input.kdfIterations,
        verifierIv: input.verifierIv,
        verifierCiphertext: input.verifierCiphertext,
        masterWrappedDek: input.masterWrappedDek,
        masterWrappedDekIv: input.masterWrappedDekIv,
        updatedAt: input.now,
      };
      configs.set(userId, updated);
      return updated;
    },

    async updateRecoverySettings(userId, input) {
      const cfg = configs.get(userId);
      if (!cfg) throw new VaultNotConfiguredError();
      if (cfg.vaultId !== input.vaultId || cfg.version !== 2) throw new VaultEpochMismatchError();

      if (
        !cfg.dekCommitmentMac ||
        !verifyDekCommitmentMac(input.dekProof, cfg.dekCommitmentMac, {
          userId,
          vaultId: input.vaultId,
        })
      ) {
        throw new InvalidVaultProofError();
      }

      const pending = pendingSetups.get(userId);
      if (
        !pending ||
        pending.enrollmentId !== input.enrollmentId ||
        pending.vaultId !== input.vaultId ||
        pending.mode !== 'update_recovery' ||
        pending.expiresAt.getTime() <= input.now.getTime()
      ) {
        throw new PendingSetupExpiredError();
      }

      let totpSecretEnc: string | null = null;
      let totpLastUsedStep: number | null = null;
      let totpWrapKeyEnc: string | null = null;
      let totpWrappedDek: string | null = null;
      let totpWrappedDekIv: string | null = null;
      if (input.enableTotp) {
        if (!pending.totpWrapKeyEnc || !input.totpWrappedDek || !input.totpWrappedDekIv) {
          throw new PendingSetupExpiredError();
        }
        const secretBytes = decryptServerSecret(pending.totpSecretEnc, {
          userId,
          vaultId: input.vaultId,
          purpose: 'totp',
        });
        try {
          const check = verifyTotpCode(secretBytes, input.totpCode ?? '', null, input.now.getTime());
          if (!check.valid) throw new InvalidTotpSetupError();
          totpSecretEnc = pending.totpSecretEnc;
          totpLastUsedStep = check.matchedStep;
          totpWrapKeyEnc = pending.totpWrapKeyEnc;
          totpWrappedDek = input.totpWrappedDek;
          totpWrappedDekIv = input.totpWrappedDekIv;
        } finally {
          secretBytes.fill(0);
        }
      }

      pendingSetups.delete(userId);
      const updated: PasswordVaultConfig = {
        ...cfg,
        recoveryQuestion: input.enableQuestion ? (input.recoveryQuestion ?? null) : null,
        recoverySalt: input.enableQuestion ? (input.recoverySalt ?? null) : null,
        recoveryIterations: input.enableQuestion ? (input.recoveryIterations ?? null) : null,
        recoveryProofMac: input.enableQuestion ? (input.recoveryProofMac ?? null) : null,
        recoveryPepperEnc: input.enableQuestion ? pending.recoveryPepperEnc : null,
        recoveryWrappedDek: input.enableQuestion ? (input.recoveryWrappedDek ?? null) : null,
        recoveryWrappedDekIv: input.enableQuestion ? (input.recoveryWrappedDekIv ?? null) : null,
        totpEnabled: input.enableTotp,
        totpSecretEnc,
        totpLastUsedStep,
        totpWrapKeyEnc,
        totpWrappedDek,
        totpWrappedDekIv,
        updatedAt: input.now,
      };
      configs.set(userId, updated);
      return updated;
    },

    async upgradeVaultV1ToV2(userId, input, reencrypted, now) {
      const cfg = configs.get(userId);
      if (!cfg) throw new VaultNotConfiguredError();
      if (cfg.vaultId !== input.vaultId) throw new VaultEpochMismatchError();
      if (cfg.version !== 1) throw new VaultAlreadyConfiguredError();
      const pending = pendingSetups.get(userId);
      if (
        !pending ||
        pending.enrollmentId !== input.enrollmentId ||
        pending.vaultId !== input.vaultId ||
        pending.mode !== 'upgrade' ||
        pending.expiresAt.getTime() <= now.getTime()
      ) {
        throw new PendingSetupExpiredError();
      }

      let totpSecretEnc: string | null = null;
      let totpLastUsedStep: number | null = null;
      let totpWrapKeyEnc: string | null = null;
      let totpWrappedDek: string | null = null;
      let totpWrappedDekIv: string | null = null;
      if (input.enableTotp) {
        if (!pending.totpWrapKeyEnc || !input.totpWrappedDek || !input.totpWrappedDekIv) {
          throw new PendingSetupExpiredError();
        }
        const secretBytes = decryptServerSecret(pending.totpSecretEnc, {
          userId,
          vaultId: input.vaultId,
          purpose: 'totp',
        });
        try {
          const check = verifyTotpCode(secretBytes, input.totpCode ?? '', null, now.getTime());
          if (!check.valid) throw new InvalidTotpSetupError();
          totpSecretEnc = pending.totpSecretEnc;
          totpLastUsedStep = check.matchedStep;
          totpWrapKeyEnc = pending.totpWrapKeyEnc;
          totpWrappedDek = input.totpWrappedDek;
          totpWrappedDekIv = input.totpWrappedDekIv;
        } finally {
          secretBytes.fill(0);
        }
      }

      const owned = Array.from(entries.values()).filter(
        (e) => e.userId === userId && e.vaultId === input.vaultId
      );
      if (owned.length !== reencrypted.length) throw new VaultEpochMismatchError();
      const seenIvs = new Set<string>([input.verifierIv]);
      for (const item of reencrypted) {
        const existing = entries.get(item.id);
        if (!existing || existing.userId !== userId || existing.vaultId !== input.vaultId) {
          throw new VaultEpochMismatchError();
        }
        if (seenIvs.has(item.iv)) throw new IvReuseError();
        seenIvs.add(item.iv);
      }

      for (const item of reencrypted) {
        const existing = entries.get(item.id)!;
        entries.set(item.id, {
          ...existing,
          iv: item.iv,
          ciphertext: item.ciphertext,
          version: 2,
          // Preserve original updatedAt sort order!
        });
      }

      pendingSetups.delete(userId);
      const updated: PasswordVaultConfig = {
        ...cfg,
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
        recoveryPepperEnc: input.enableQuestion ? pending.recoveryPepperEnc : null,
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
      };
      configs.set(userId, updated);
      return updated;
    },

    async resetVault(userId) {
      configs.delete(userId);
      pendingSetups.delete(userId);
      for (const [gid, g] of recoveryGrants.entries()) {
        if (g.userId === userId) recoveryGrants.delete(gid);
      }
      for (const [id, row] of entries.entries()) {
        if (row.userId === userId) entries.delete(id);
      }
    },

    async createEntry(userId, input) {
      const cfg = configs.get(userId);
      if (!cfg) throw new VaultNotConfiguredError();
      if (cfg.vaultId !== input.vaultId || cfg.version !== input.version) {
        throw new VaultEpochMismatchError();
      }
      if (cfg.verifierIv === input.iv) throw new IvReuseError();

      const owned = Array.from(entries.values()).filter(
        (e) => e.userId === userId && e.vaultId === input.vaultId
      );
      if (owned.length >= maxEntries) throw new PasswordLimitExceededError();
      if (owned.some((e) => e.iv === input.iv)) throw new IvReuseError();
      if (entries.has(input.id)) throw new EntryIdConflictError();

      const now = new Date(++tick);
      const row: PasswordEntryRow = {
        id: input.id,
        userId,
        vaultId: input.vaultId,
        iv: input.iv,
        ciphertext: input.ciphertext,
        version: input.version,
        createdAt: now,
        updatedAt: now,
      };
      entries.set(row.id, row);
      return row;
    },

    async updateEntry(userId, entryId, input) {
      const cfg = configs.get(userId);
      if (!cfg) throw new VaultNotConfiguredError();
      if (cfg.vaultId !== input.vaultId || cfg.version !== input.version) {
        throw new VaultEpochMismatchError();
      }
      if (cfg.verifierIv === input.iv) throw new IvReuseError();

      const existing = entries.get(entryId);
      if (!existing || existing.userId !== userId || existing.vaultId !== input.vaultId) {
        return null;
      }
      if (existing.iv === input.iv) throw new IvReuseError();
      for (const row of entries.values()) {
        if (row.userId === userId && row.id !== entryId && row.iv === input.iv) {
          throw new IvReuseError();
        }
      }

      const updated: PasswordEntryRow = {
        ...existing,
        iv: input.iv,
        ciphertext: input.ciphertext,
        version: input.version,
        updatedAt: new Date(++tick),
      };
      entries.set(entryId, updated);
      return updated;
    },

    async deleteEntry(userId, entryId) {
      const existing = entries.get(entryId);
      if (!existing || existing.userId !== userId) return false;
      entries.delete(entryId);
      return true;
    },
  };

  const deps: PasswordHandlerDeps = {
    verifyToken: makeVerifier(() => nowRef.value),
    repo,
    nowMs: () => nowRef.value,
  };

  return { deps, configs, entries, pendingSetups, recoveryGrants };
}

describe('Zero-Knowledge Password Vault Crypto, Non-Destructive Recovery & API Security', () => {
  beforeEach(() => {
    resetDevRateLimits();
  });

  it('performs non-destructive Master Passphrase reset via Favorite Person (NFC normalized) + Microsoft Authenticator TOTP while keeping ALL saved passwords intact', async () => {
    const nowRef = { value: 1_798_100_000_000 };
    const { deps, configs } = createPasswordHarness(500, nowRef);

    // Admin accounts are strictly blocked
    const adminInit = await handleInitPasswordSetup(
      new NextRequest('http://localhost:3000/api/passwords/setup/init', {
        method: 'POST',
        headers: { Authorization: `Bearer ${TOKEN_ADMIN}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ mode: 'setup' }),
      }),
      deps
    );
    expect(adminInit.status).toBe(403);

    // Malformed JSON on setup/init returns 400 INVALID_JSON
    const badJsonInit = await handleInitPasswordSetup(
      new NextRequest('http://localhost:3000/api/passwords/setup/init', {
        method: 'POST',
        headers: { Authorization: `Bearer ${TOKEN_A}`, 'Content-Type': 'application/json' },
        body: '{not-valid-json',
      }),
      deps
    );
    expect(badJsonInit.status).toBe(400);

    // Alice initializes v2 vault setup
    const initRes = await handleInitPasswordSetup(
      new NextRequest('http://localhost:3000/api/passwords/setup/init', {
        method: 'POST',
        headers: { Authorization: `Bearer ${TOKEN_A}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ mode: 'setup' }),
      }),
      deps
    );
    expect(initRes.status).toBe(200);
    const initData = (await initRes.json()) as {
      enrollmentId: string;
      vaultId: string;
      recoveryPepper: string;
      totpWrapKey: string;
      totpSecretBase32: string;
      otpauthUri: string;
    };
    expect(initData.otpauthUri).toContain('otpauth://totp/MediaVault:');
    expect(initData.totpWrapKey).toBeTruthy();

    const secretBytes = decodeBase32(initData.totpSecretBase32);
    const setupStep = Math.floor(nowRef.value / 1000 / 30);
    const setupTotpCode = computeTotpCodeForStep(secretBytes, setupStep);

    // Save accented answer in NFC form ("  María  Cruz ") AND enable standalone Microsoft Authenticator option
    const { key: originalDek, setup } = await initializeVaultV2({
      passphrase: 'Original-Master-Pass-2026!',
      enableQuestion: true,
      recoveryQuestion: 'Who is your favorite person?',
      recoveryAnswer: '  Mar\u00eda  Cruz ',
      recoveryPepper: initData.recoveryPepper,
      enableTotp: true,
      totpWrapKey: initData.totpWrapKey,
      userId: 'user_alice',
      vaultId: initData.vaultId,
      iterations: MIN_KDF_ITERATIONS,
    });
    expect(originalDek.extractable).toBe(false);

    // Wrong enrollmentId rejected (prevents two-tab pepper mismatch corruption!)
    const wrongEnrollRes = await handleSetupPasswordVault(
      new NextRequest('http://localhost:3000/api/passwords/setup', {
        method: 'POST',
        headers: { Authorization: `Bearer ${TOKEN_A}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          enrollmentId: crypto.randomUUID(),
          ...setup,
          enableTotp: true,
          totpCode: setupTotpCode,
        }),
      }),
      deps
    );
    expect(wrongEnrollRes.status).toBe(409);

    // Wrong 6-digit TOTP code rejected (422) WITHOUT destroying pending enrollment
    const badTotpSetup = await handleSetupPasswordVault(
      new NextRequest('http://localhost:3000/api/passwords/setup', {
        method: 'POST',
        headers: { Authorization: `Bearer ${TOKEN_A}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          enrollmentId: initData.enrollmentId,
          ...setup,
          enableTotp: true,
          totpCode: '000000',
        }),
      }),
      deps
    );
    expect(badTotpSetup.status).toBe(422);

    // Retrying with the valid hyphen-formatted TOTP code succeeds (201)!
    const formattedCode = `${setupTotpCode.slice(0, 3)}-${setupTotpCode.slice(3)}`;
    const setupRes = await handleSetupPasswordVault(
      new NextRequest('http://localhost:3000/api/passwords/setup', {
        method: 'POST',
        headers: { Authorization: `Bearer ${TOKEN_A}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          enrollmentId: initData.enrollmentId,
          ...setup,
          enableTotp: true,
          totpCode: formattedCode,
        }),
      }),
      deps
    );
    expect(setupRes.status).toBe(201);
    const setupBody = await setupRes.text();
    expect(setupBody).not.toContain('recoveryWrappedDek');
    expect(setupBody).not.toContain('recoveryPepper');
    expect(setupBody).not.toContain('dekCommitment');
    expect(setupBody).not.toContain('totpSecret');
    expect(JSON.stringify(configs.get('user_alice'))).not.toContain('mar\u00eda');

    // Save 2 logins (Facebook & Google) under v2 DEK
    const fbEnc = await encryptPasswordEntry(
      originalDek,
      { userId: 'user_alice', vaultId: initData.vaultId, version: 2 },
      {
        title: 'Facebook',
        website: 'https://facebook.com',
        username: 'alice.fb@gmail.com',
        password: 'FbSuperSecret!2026',
        notes: 'Family account',
        category: 'social',
      }
    );
    const ggEnc = await encryptPasswordEntry(
      originalDek,
      { userId: 'user_alice', vaultId: initData.vaultId, version: 2 },
      {
        title: 'Google',
        website: 'https://accounts.google.com',
        username: 'alice@gmail.com',
        password: 'GoogleSecret#9999',
        notes: 'Recovery email',
        category: 'email',
      }
    );
    for (const blob of [fbEnc, ggEnc]) {
      const res = await handleCreatePasswordEntry(
        new NextRequest('http://localhost:3000/api/passwords', {
          method: 'POST',
          headers: { Authorization: `Bearer ${TOKEN_A}`, 'Content-Type': 'application/json' },
          body: JSON.stringify(blob),
        }),
        deps
      );
      expect(res.status).toBe(201);
    }

    // Fetch recovery meta
    const metaRes = await handleGetRecoveryMeta(
      new NextRequest('http://localhost:3000/api/passwords/recovery/meta', {
        headers: { Authorization: `Bearer ${TOKEN_A}` },
      }),
      deps
    );
    const meta = (await metaRes.json()) as {
      recoverable: boolean;
      questionRecoveryAvailable: boolean;
      totpRecoveryAvailable: boolean;
      recoveryQuestion: string;
      recoverySalt: string;
      recoveryIterations: number;
      totpEnabled: boolean;
    };
    expect(meta.recoverable).toBe(true);
    expect(meta.questionRecoveryAvailable).toBe(true);
    expect(meta.totpRecoveryAvailable).toBe(true);
    expect(meta.totpEnabled).toBe(true);

    // Derive using macOS-style NFD decomposed Unicode ("MARI\u0301A   cruz") -> MUST match NFC!
    const recSaltBytes = base64ToBytes(meta.recoverySalt);
    const { proofHash: validProofHash, clientWrapSecret } = await deriveRecoveryMaterial(
      'MARI\u0301A   cruz',
      recSaltBytes,
      meta.recoveryIterations
    );

    // Stale Google token (>15m) rejected with 403 BEFORE consuming any recovery challenge quota!
    const staleRes = await handleRecoveryChallenge(
      new NextRequest('http://localhost:3000/api/passwords/recovery/challenge', {
        method: 'POST',
        headers: { Authorization: `Bearer ${TOKEN_A_STALE}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ method: 'question', proofHash: validProofHash }),
      }),
      deps
    );
    expect(staleRes.status).toBe(403);

    // Consume 4 failed attempts (1 TOTP replay + 3 wrong question answers), then succeed on 5th via QUESTION ONLY (no TOTP required!)
    const replayTotp = await handleRecoveryChallenge(
      new NextRequest('http://localhost:3000/api/passwords/recovery/challenge', {
        method: 'POST',
        headers: { Authorization: `Bearer ${TOKEN_A}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ method: 'totp', totpCode: setupTotpCode }),
      }),
      deps
    );
    expect(replayTotp.status).toBe(403);

    const wrongMat = await deriveRecoveryMaterial('John Doe', recSaltBytes, meta.recoveryIterations);

    for (let i = 0; i < 3; i += 1) {
      const r = await handleRecoveryChallenge(
        new NextRequest('http://localhost:3000/api/passwords/recovery/challenge', {
          method: 'POST',
          headers: { Authorization: `Bearer ${TOKEN_A}`, 'Content-Type': 'application/json' },
          body: JSON.stringify({ method: 'question', proofHash: wrongMat.proofHash }),
        }),
        deps
      );
      expect(r.status).toBe(403);
    }

    // Attempt #5/5 succeeds on /challenge with Recovery Question ONLY (no authenticator code sent)!
    const challengeRes = await handleRecoveryChallenge(
      new NextRequest('http://localhost:3000/api/passwords/recovery/challenge', {
        method: 'POST',
        headers: { Authorization: `Bearer ${TOKEN_A}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ method: 'question', proofHash: validProofHash }),
      }),
      deps
    );
    expect(challengeRes.status).toBe(200);
    const challengeData = (await challengeRes.json()) as {
      method: 'question';
      grantId: string;
      vaultId: string;
      recoveryPepper: string;
      recoveryWrappedDek: string;
      recoveryWrappedDekIv: string;
    };
    expect(challengeData.method).toBe('question');

    // Attempt #6/5 hits 429 RATE_LIMITED on /challenge...
    const sixthChallenge = await handleRecoveryChallenge(
      new NextRequest('http://localhost:3000/api/passwords/recovery/challenge', {
        method: 'POST',
        headers: { Authorization: `Bearer ${TOKEN_A}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ method: 'totp', totpCode: '123456' }),
      }),
      deps
    );
    expect(sixthChallenge.status).toBe(429);

    // ...YET /recovery/complete STILL succeeds immediately using its separate bucket (no self-DoS)!
    const { masterEnvelope } = await recoverAndRewrapVaultV2({
      clientWrapSecret,
      recoveryPepper: challengeData.recoveryPepper,
      recoveryWrappedDek: challengeData.recoveryWrappedDek,
      recoveryWrappedDekIv: challengeData.recoveryWrappedDekIv,
      newPassphrase: 'BrandNew-Master-Pass-2027!',
      userId: 'user_alice',
      vaultId: challengeData.vaultId,
      iterations: MIN_KDF_ITERATIONS,
    });
    clientWrapSecret.fill(0);

    // Wrong dekProof rejected with 403 INVALID_VAULT_PROOF (prevents rotating to wrong key)
    const badDekComplete = await handleRecoveryComplete(
      new NextRequest('http://localhost:3000/api/passwords/recovery/complete', {
        method: 'POST',
        headers: { Authorization: `Bearer ${TOKEN_A}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          grantId: challengeData.grantId,
          vaultId: challengeData.vaultId,
          ...masterEnvelope,
          dekProof: Buffer.alloc(32, 7).toString('base64'),
        }),
      }),
      deps
    );
    expect(badDekComplete.status).toBe(403);

    // Reusing an entry's IV as verifierIv rejected with 409 IV_REUSE_REJECTED
    const ivCollideComplete = await handleRecoveryComplete(
      new NextRequest('http://localhost:3000/api/passwords/recovery/complete', {
        method: 'POST',
        headers: { Authorization: `Bearer ${TOKEN_A}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          grantId: challengeData.grantId,
          vaultId: challengeData.vaultId,
          ...masterEnvelope,
          verifierIv: fbEnc.iv,
        }),
      }),
      deps
    );
    expect(ivCollideComplete.status).toBe(409);

    // Legitimate /recovery/complete succeeds (200)!
    const completeRes = await handleRecoveryComplete(
      new NextRequest('http://localhost:3000/api/passwords/recovery/complete', {
        method: 'POST',
        headers: { Authorization: `Bearer ${TOKEN_A}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          grantId: challengeData.grantId,
          vaultId: challengeData.vaultId,
          ...masterEnvelope,
        }),
      }),
      deps
    );
    expect(completeRes.status).toBe(200);

    // Single-use grant: replaying grantId fails (403)
    const replayGrant = await handleRecoveryComplete(
      new NextRequest('http://localhost:3000/api/passwords/recovery/complete', {
        method: 'POST',
        headers: { Authorization: `Bearer ${TOKEN_A}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          grantId: challengeData.grantId,
          vaultId: challengeData.vaultId,
          ...masterEnvelope,
        }),
      }),
      deps
    );
    expect(replayGrant.status).toBe(403);

    // Old Master Passphrase fails, NEW unlocks, AND both saved passwords are 100% intact!
    const listRes = await handleListPasswords(
      new NextRequest('http://localhost:3000/api/passwords', {
        headers: { Authorization: `Bearer ${TOKEN_A}` },
      }),
      deps
    );
    const listData = (await listRes.json()) as {
      config: Parameters<typeof unlockVaultCrypto>[2];
      entries: Array<{ id: string; vaultId: string; iv: string; ciphertext: string; version: number }>;
    };
    expect(listData.entries).toHaveLength(2);

    await expect(
      unlockVaultCrypto('Original-Master-Pass-2026!', 'user_alice', listData.config)
    ).rejects.toThrow(/Incorrect master passphrase/);

    const newUnlockedDek = await unlockVaultCrypto(
      'BrandNew-Master-Pass-2027!',
      'user_alice',
      listData.config
    );
    const decryptedAll = await Promise.all(
      listData.entries.map((e) =>
        decryptPasswordEntry(newUnlockedDek, { userId: 'user_alice', vaultId: initData.vaultId }, e)
      )
    );
    expect(decryptedAll.map((d) => `${d.title}:${d.password}`).sort()).toEqual([
      'Facebook:FbSuperSecret!2026',
      'Google:GoogleSecret#9999',
    ]);

    // NOW reset a SECOND time using Microsoft Authenticator ONLY (NO recovery question answer!)
    resetDevRateLimits();
    nowRef.value += 30_000;
    const totpOnlyStep = Math.floor(nowRef.value / 1000 / 30);
    const totpOnlyCode = computeTotpCodeForStep(secretBytes, totpOnlyStep);

    const totpChalRes = await handleRecoveryChallenge(
      new NextRequest('http://localhost:3000/api/passwords/recovery/challenge', {
        method: 'POST',
        headers: { Authorization: `Bearer ${TOKEN_A}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ method: 'totp', totpCode: totpOnlyCode }),
      }),
      deps
    );
    expect(totpChalRes.status).toBe(200);
    const totpChalData = (await totpChalRes.json()) as {
      method: 'totp';
      grantId: string;
      vaultId: string;
      totpWrapKey: string;
      totpWrappedDek: string;
      totpWrappedDekIv: string;
    };
    expect(totpChalData.method).toBe('totp');

    const { masterEnvelope: totpMasterEnvelope } = await recoverWithTotpAndRewrapVaultV2({
      totpWrapKey: totpChalData.totpWrapKey,
      totpWrappedDek: totpChalData.totpWrappedDek,
      totpWrappedDekIv: totpChalData.totpWrappedDekIv,
      newPassphrase: 'TotpOnly-Reset-Pass-2028!',
      userId: 'user_alice',
      vaultId: totpChalData.vaultId,
      iterations: MIN_KDF_ITERATIONS,
    });
    const totpCompleteRes = await handleRecoveryComplete(
      new NextRequest('http://localhost:3000/api/passwords/recovery/complete', {
        method: 'POST',
        headers: { Authorization: `Bearer ${TOKEN_A}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          grantId: totpChalData.grantId,
          vaultId: totpChalData.vaultId,
          ...totpMasterEnvelope,
        }),
      }),
      deps
    );
    expect(totpCompleteRes.status).toBe(200);

    const listAfterTotpRes = await handleListPasswords(
      new NextRequest('http://localhost:3000/api/passwords', {
        headers: { Authorization: `Bearer ${TOKEN_A}` },
      }),
      deps
    );
    const listAfterTotp = (await listAfterTotpRes.json()) as {
      config: Parameters<typeof unlockVaultCrypto>[2];
      entries: Array<{ id: string; vaultId: string; iv: string; ciphertext: string; version: number }>;
    };
    const totpUnlockedDek = await unlockVaultCrypto(
      'TotpOnly-Reset-Pass-2028!',
      'user_alice',
      listAfterTotp.config
    );
    const decryptedAfterTotp = await Promise.all(
      listAfterTotp.entries.map((e) =>
        decryptPasswordEntry(totpUnlockedDek, { userId: 'user_alice', vaultId: initData.vaultId }, e)
      )
    );
    expect(decryptedAfterTotp.map((d) => `${d.title}:${d.password}`).sort()).toEqual([
      'Facebook:FbSuperSecret!2026',
      'Google:GoogleSecret#9999',
    ]);
  });

  it('enforces DEK ownership proof on /recovery/settings, supports toggling independent options, and preserves sort order on v1 -> v2 upgrade', async () => {
    const nowRef = { value: 1_798_200_000_000 };
    const { deps, configs, entries } = createPasswordHarness(500, nowRef);

    // Option A: Alice sets up with Favorite Person ONLY (enableTotp: false)
    const initRes = await handleInitPasswordSetup(
      new NextRequest('http://localhost:3000/api/passwords/setup/init', {
        method: 'POST',
        headers: { Authorization: `Bearer ${TOKEN_A}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ mode: 'setup' }),
      }),
      deps
    );
    const init = (await initRes.json()) as {
      enrollmentId: string;
      vaultId: string;
      recoveryPepper: string;
    };
    const { setup } = await initializeVaultV2({
      passphrase: 'OptionA-Passphrase-99!',
      recoveryQuestion: 'Who is your favorite person?',
      recoveryAnswer: 'Grandma Rose',
      recoveryPepper: init.recoveryPepper,
      userId: 'user_alice',
      vaultId: init.vaultId,
      iterations: MIN_KDF_ITERATIONS,
    });
    const setupRes = await handleSetupPasswordVault(
      new NextRequest('http://localhost:3000/api/passwords/setup', {
        method: 'POST',
        headers: { Authorization: `Bearer ${TOKEN_A}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ enrollmentId: init.enrollmentId, ...setup, enableTotp: false }),
      }),
      deps
    );
    expect(setupRes.status).toBe(201);
    const setupJson = (await setupRes.json()) as {
      config: Parameters<typeof rewrapRecoveryEnvelopeV2>[0]['config'];
    };

    // Init update_recovery enrollment
    const updInitRes = await handleInitPasswordSetup(
      new NextRequest('http://localhost:3000/api/passwords/setup/init', {
        method: 'POST',
        headers: { Authorization: `Bearer ${TOKEN_A}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ mode: 'update_recovery' }),
      }),
      deps
    );
    const updInit = (await updInitRes.json()) as {
      enrollmentId: string;
      vaultId: string;
      recoveryPepper: string;
      totpWrapKey: string;
      totpSecretBase32: string;
    };
    const recUpdate = await rewrapRecoveryEnvelopeV2({
      currentPassphrase: 'OptionA-Passphrase-99!',
      config: setupJson.config,
      enableQuestion: true,
      newRecoveryQuestion: 'Who is your favorite person?',
      newRecoveryAnswer: 'Best Friend Alex',
      newRecoveryPepper: updInit.recoveryPepper,
      enableTotp: true,
      newTotpWrapKey: updInit.totpWrapKey,
      userId: 'user_alice',
      iterations: MIN_KDF_ITERATIONS,
    });
    const code1 = computeTotpCodeForStep(
      decodeBase32(updInit.totpSecretBase32),
      Math.floor(nowRef.value / 1000 / 30)
    );

    // Sabotage attempt with forged dekProof (stolen Google token on locked vault) -> 403 INVALID_VAULT_PROOF!
    const sabotageRes = await handleUpdateRecoverySettings(
      new NextRequest('http://localhost:3000/api/passwords/recovery/settings', {
        method: 'POST',
        headers: { Authorization: `Bearer ${TOKEN_A}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          enrollmentId: updInit.enrollmentId,
          vaultId: updInit.vaultId,
          ...recUpdate,
          dekProof: Buffer.alloc(32, 9).toString('base64'),
          enableTotp: false,
        }),
      }),
      deps
    );
    expect(sabotageRes.status).toBe(403);

    // Genuine owner links Microsoft Authenticator as an independent option cleanly (200)
    const linkRes = await handleUpdateRecoverySettings(
      new NextRequest('http://localhost:3000/api/passwords/recovery/settings', {
        method: 'POST',
        headers: { Authorization: `Bearer ${TOKEN_A}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          enrollmentId: updInit.enrollmentId,
          vaultId: updInit.vaultId,
          ...recUpdate,
          enableTotp: true,
          totpCode: code1,
        }),
      }),
      deps
    );
    expect(linkRes.status).toBe(200);
    const linkedConfig = ((await linkRes.json()) as {
      config: Parameters<typeof rewrapRecoveryEnvelopeV2>[0]['config'] & {
        questionRecoveryAvailable: boolean;
        totpRecoveryAvailable: boolean;
      };
    }).config;
    expect(linkedConfig.totpEnabled).toBe(true);
    expect(linkedConfig.questionRecoveryAvailable).toBe(true);
    expect(linkedConfig.totpRecoveryAvailable).toBe(true);

    // Attempting to disable BOTH options at once is rejected (422)
    const updInit2Res = await handleInitPasswordSetup(
      new NextRequest('http://localhost:3000/api/passwords/setup/init', {
        method: 'POST',
        headers: { Authorization: `Bearer ${TOKEN_A}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ mode: 'update_recovery' }),
      }),
      deps
    );
    const updInit2 = (await updInit2Res.json()) as {
      enrollmentId: string;
      vaultId: string;
      recoveryPepper: string;
      totpWrapKey: string;
    };
    const disableBothRes = await handleUpdateRecoverySettings(
      new NextRequest('http://localhost:3000/api/passwords/recovery/settings', {
        method: 'POST',
        headers: { Authorization: `Bearer ${TOKEN_A}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          enrollmentId: updInit2.enrollmentId,
          vaultId: updInit2.vaultId,
          dekProof: recUpdate.dekProof,
          enableQuestion: false,
          enableTotp: false,
        }),
      }),
      deps
    );
    expect(disableBothRes.status).toBe(422);

    // Owner with Master Passphrase (valid dekProof) can switch cleanly back to Question-only (e.g. lost phone)
    const recUpdate2 = await rewrapRecoveryEnvelopeV2({
      currentPassphrase: 'OptionA-Passphrase-99!',
      config: linkedConfig,
      enableQuestion: true,
      newRecoveryQuestion: 'Who is your favorite person?',
      newRecoveryAnswer: 'Best Friend Alex',
      newRecoveryPepper: updInit2.recoveryPepper,
      enableTotp: false,
      userId: 'user_alice',
      iterations: MIN_KDF_ITERATIONS,
    });
    const switchQuestionOnly = await handleUpdateRecoverySettings(
      new NextRequest('http://localhost:3000/api/passwords/recovery/settings', {
        method: 'POST',
        headers: { Authorization: `Bearer ${TOKEN_A}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          enrollmentId: updInit2.enrollmentId,
          vaultId: updInit2.vaultId,
          ...recUpdate2,
          enableTotp: false,
        }),
      }),
      deps
    );
    expect(switchQuestionOnly.status).toBe(200);

    // Legacy v1 vault row (pre-existing in DB) cannot be created via /setup (strictly v2-only now)
    const { key: bobV1Key, config: bobV1Config } = await initializeVaultCrypto(
      'Bob-Legacy-V1-Pass-88!',
      'user_bob',
      MIN_KDF_ITERATIONS
    );
    const downgradeSetup = await handleSetupPasswordVault(
      new NextRequest('http://localhost:3000/api/passwords/setup', {
        method: 'POST',
        headers: { Authorization: `Bearer ${TOKEN_B}`, 'Content-Type': 'application/json' },
        body: JSON.stringify(bobV1Config),
      }),
      deps
    );
    expect(downgradeSetup.status).toBe(422);

    // Seed pre-existing legacy v1 DB row & entry for Bob, then test v1 -> v2 upgrade
    const originalUpdatedAt = new Date(nowRef.value - 86_400_000);
    configs.set('user_bob', {
      userId: 'user_bob',
      vaultId: bobV1Config.vaultId,
      kdfSalt: bobV1Config.kdfSalt,
      kdfIterations: bobV1Config.kdfIterations,
      verifierIv: bobV1Config.verifierIv,
      verifierCiphertext: bobV1Config.verifierCiphertext,
      masterWrappedDek: null,
      masterWrappedDekIv: null,
      dekCommitmentMac: null,
      recoveryQuestion: null,
      recoverySalt: null,
      recoveryIterations: null,
      recoveryProofMac: null,
      recoveryPepperEnc: null,
      recoveryWrappedDek: null,
      recoveryWrappedDekIv: null,
      totpEnabled: false,
      totpSecretEnc: null,
      totpLastUsedStep: null,
      totpWrapKeyEnc: null,
      totpWrappedDek: null,
      totpWrappedDekIv: null,
      version: 1,
      createdAt: originalUpdatedAt,
      updatedAt: originalUpdatedAt,
    });
    const bobV1Entry = await encryptPasswordEntry(
      bobV1Key,
      { userId: 'user_bob', vaultId: bobV1Config.vaultId, version: 1 },
      {
        title: 'Instagram',
        website: 'https://instagram.com',
        username: 'bob.ig',
        password: 'OldIgPassword!123',
        notes: '',
        category: 'social',
      }
    );
    entries.set(bobV1Entry.id, {
      id: bobV1Entry.id,
      userId: 'user_bob',
      vaultId: bobV1Config.vaultId,
      iv: bobV1Entry.iv,
      ciphertext: bobV1Entry.ciphertext,
      version: 1,
      createdAt: originalUpdatedAt,
      updatedAt: originalUpdatedAt,
    });

    const bobUpgradeInitRes = await handleInitPasswordSetup(
      new NextRequest('http://localhost:3000/api/passwords/setup/init', {
        method: 'POST',
        headers: { Authorization: `Bearer ${TOKEN_B}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ mode: 'upgrade' }),
      }),
      deps
    );
    const bobUpgradeInit = (await bobUpgradeInitRes.json()) as {
      enrollmentId: string;
      vaultId: string;
      recoveryPepper: string;
    };
    const { key: bobV2Dek, setup: bobV2Setup } = await initializeVaultV2({
      passphrase: 'Bob-Legacy-V1-Pass-88!',
      recoveryQuestion: 'Who is your favorite person?',
      recoveryAnswer: 'Sister Ana',
      recoveryPepper: bobUpgradeInit.recoveryPepper,
      userId: 'user_bob',
      vaultId: bobUpgradeInit.vaultId,
      iterations: MIN_KDF_ITERATIONS,
    });
    const bobV2Entry = await encryptPasswordEntry(
      bobV2Dek,
      { userId: 'user_bob', vaultId: bobV1Config.vaultId, entryId: bobV1Entry.id, version: 2 },
      {
        title: 'Instagram',
        website: 'https://instagram.com',
        username: 'bob.ig',
        password: 'OldIgPassword!123',
        notes: '',
        category: 'social',
      }
    );

    // Calling /recovery/settings on a v1 vault with an 'upgrade' enrollment is strictly blocked (409)
    const crossModeAttempt = await handleUpdateRecoverySettings(
      new NextRequest('http://localhost:3000/api/passwords/recovery/settings', {
        method: 'POST',
        headers: { Authorization: `Bearer ${TOKEN_B}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          enrollmentId: bobUpgradeInit.enrollmentId,
          vaultId: bobUpgradeInit.vaultId,
          dekProof: bobV2Setup.dekProof,
          recoveryQuestion: bobV2Setup.recoveryQuestion,
          recoverySalt: bobV2Setup.recoverySalt,
          recoveryIterations: bobV2Setup.recoveryIterations,
          proofHash: bobV2Setup.proofHash,
          recoveryWrappedDek: bobV2Setup.recoveryWrappedDek,
          recoveryWrappedDekIv: bobV2Setup.recoveryWrappedDekIv,
          enableTotp: false,
        }),
      }),
      deps
    );
    expect(crossModeAttempt.status).toBe(409);

    // Real upgrade succeeds (200) AND preserves original entry updatedAt timestamp!
    const bobUpgradeRes = await handleUpgradeVaultV1ToV2(
      new NextRequest('http://localhost:3000/api/passwords/upgrade', {
        method: 'POST',
        headers: { Authorization: `Bearer ${TOKEN_B}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          enrollmentId: bobUpgradeInit.enrollmentId,
          ...bobV2Setup,
          enableTotp: false,
          entries: [
            {
              id: bobV2Entry.id,
              iv: bobV2Entry.iv,
              ciphertext: bobV2Entry.ciphertext,
              version: 2,
            },
          ],
        }),
      }),
      deps
    );
    expect(bobUpgradeRes.status).toBe(200);
    expect(entries.get(bobV1Entry.id)?.updatedAt.getTime()).toBe(originalUpdatedAt.getTime());
  });

  it('enforces BOLA, AAD binding, IV non-reuse, body caps, and emergency wipe auth', async () => {
    const { deps } = createPasswordHarness();
    const initRes = await handleInitPasswordSetup(
      new NextRequest('http://localhost:3000/api/passwords/setup/init', {
        method: 'POST',
        headers: { Authorization: `Bearer ${TOKEN_A}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ mode: 'setup' }),
      }),
      deps
    );
    const init = (await initRes.json()) as {
      enrollmentId: string;
      vaultId: string;
      recoveryPepper: string;
    };
    const { key, setup } = await initializeVaultV2({
      passphrase: 'Alice-Master-Vault-Key-42!',
      recoveryQuestion: 'Who is your favorite person?',
      recoveryAnswer: 'Mom',
      recoveryPepper: init.recoveryPepper,
      userId: 'user_alice',
      vaultId: init.vaultId,
      iterations: MIN_KDF_ITERATIONS,
    });

    // Unauthenticated returns 401 without touching DB
    const prevDbUrl = process.env.DATABASE_URL;
    try {
      delete process.env.DATABASE_URL;
      const unauth = await handleListPasswords(
        new NextRequest('http://localhost:3000/api/passwords'),
        { verifyToken: makeVerifier(() => Date.now()) }
      );
      expect(unauth.status).toBe(401);
    } finally {
      if (prevDbUrl) process.env.DATABASE_URL = prevDbUrl;
    }

    const hugeBody = await handleSetupPasswordVault(
      new NextRequest('http://localhost:3000/api/passwords/setup', {
        method: 'POST',
        headers: { Authorization: `Bearer ${TOKEN_A}`, 'Content-Type': 'application/json' },
        body: 'x'.repeat(12_000),
      }),
      deps
    );
    expect(hugeBody.status).toBe(413);

    const setupRes = await handleSetupPasswordVault(
      new NextRequest('http://localhost:3000/api/passwords/setup', {
        method: 'POST',
        headers: { Authorization: `Bearer ${TOKEN_A}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ enrollmentId: init.enrollmentId, ...setup, enableTotp: false }),
      }),
      deps
    );
    expect(setupRes.status).toBe(201);

    const enc1 = await encryptPasswordEntry(
      key,
      { userId: 'user_alice', vaultId: init.vaultId, version: 2 },
      {
        title: 'Google',
        website: 'google.com',
        username: 'alice@gmail.com',
        password: 'MyGooglePassword#88',
        notes: '',
        category: 'email',
      }
    );

    await expect(
      decryptPasswordEntry(
        key,
        { userId: 'user_alice', vaultId: init.vaultId },
        { ...enc1, id: crypto.randomUUID() }
      )
    ).rejects.toThrow();

    const createRes = await handleCreatePasswordEntry(
      new NextRequest('http://localhost:3000/api/passwords', {
        method: 'POST',
        headers: { Authorization: `Bearer ${TOKEN_A}`, 'Content-Type': 'application/json' },
        body: JSON.stringify(enc1),
      }),
      deps
    );
    expect(createRes.status).toBe(201);

    const ivReuse = await handleUpdatePasswordEntry(
      new NextRequest(`http://localhost:3000/api/passwords/${enc1.id}`, {
        method: 'PATCH',
        headers: { Authorization: `Bearer ${TOKEN_A}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          vaultId: enc1.vaultId,
          iv: enc1.iv,
          ciphertext: enc1.ciphertext,
          version: 2,
        }),
      }),
      enc1.id,
      deps
    );
    expect(ivReuse.status).toBe(409);

    const bobDelete = await handleDeletePasswordEntry(
      new NextRequest(`http://localhost:3000/api/passwords/${enc1.id}`, {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${TOKEN_B}` },
      }),
      enc1.id,
      deps
    );
    expect(bobDelete.status).toBe(404);

    const staleReset = await handleResetPasswordVault(
      new NextRequest('http://localhost:3000/api/passwords/reset', {
        method: 'POST',
        headers: { Authorization: `Bearer ${TOKEN_A_STALE}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ confirmReset: true }),
      }),
      deps
    );
    expect(staleReset.status).toBe(403);

    const goodReset = await handleResetPasswordVault(
      new NextRequest('http://localhost:3000/api/passwords/reset', {
        method: 'POST',
        headers: { Authorization: `Bearer ${TOKEN_A}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ confirmReset: true }),
      }),
      deps
    );
    expect(goodReset.status).toBe(200);
  });

  it('verifies RFC 6238 TOTP vectors, Unicode NFC normalization, IP extraction, generator NaN guard, canonical base64, and URL sanitizer', () => {
    const rfcSecret = Buffer.from('12345678901234567890', 'utf8');
    const b32 = encodeBase32(rfcSecret);
    expect(decodeBase32(b32).equals(rfcSecret)).toBe(true);
    expect(computeTotpCodeForStep(rfcSecret, 1)).toBe('287082');

    expect(verifyTotpCode(rfcSecret, '287-082', null, 59_000)).toEqual({
      valid: true,
      matchedStep: 1,
    });
    expect(verifyTotpCode(rfcSecret, '287082', 1, 59_000)).toEqual({ valid: false });

    // NFC Unicode normalization
    expect(normalizeRecoveryAnswer('  Mari\u0301a   Cruz ')).toBe(
      normalizeRecoveryAnswer('Mar\u00eda cruz')
    );

    const req = new NextRequest('http://localhost:3000/api/passwords', {
      headers: {
        'cf-connecting-ip': '198.51.100.99',
        'x-vercel-forwarded-for': '203.0.113.10',
      },
    });
    expect(getTrustedClientIp(req)).toBe('203.0.113.10');

    expect(
      generateStrongPassword({
        length: Number.NaN,
        uppercase: true,
        lowercase: true,
        numbers: true,
        symbols: true,
      })
    ).toHaveLength(20);

    expect(() => base64ToBytes('not!valid!b64!')).toThrow(/Invalid base64/);
    expect(
      passwordEntryCreateSchema.safeParse({
        id: crypto.randomUUID(),
        vaultId: crypto.randomUUID(),
        iv: 'AAAAAAAAAAAAAAAA',
        ciphertext: 'AAAAAAAAAAAAAAAAAAAAAAAB==',
        version: 2,
      }).success
    ).toBe(false);
    expect(sanitizeExternalHttpUrl('javascript:alert(1)')).toBeNull();
    expect(sanitizeExternalHttpUrl('facebook.com@evil.com')).toBeNull();
    expect(sanitizeExternalHttpUrl('facebook.com')).toBe('https://facebook.com/');
  });

  it('supports backward-compatible multi-account service cards, bounds checks, and preserves all accounts through non-destructive recovery', async () => {
    const nowRef = { value: 1_750_000_000_000 };
    const { deps } = createPasswordHarness(500, nowRef);

    // 1. Set up v2 recoverable vault
    const initRes = await handleInitPasswordSetup(
      new NextRequest('http://localhost:3000/api/passwords/setup/init', {
        method: 'POST',
        headers: { Authorization: `Bearer ${TOKEN_A}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ mode: 'setup' }),
      }),
      deps
    );
    expect(initRes.status).toBe(200);
    const init = (await initRes.json()) as {
      enrollmentId: string;
      vaultId: string;
      recoveryPepper: string;
    };

    const { key, setup } = await initializeVaultV2({
      passphrase: 'ChessMasterPassphrase!2026',
      recoveryQuestion: 'Who is your favorite person?',
      recoveryAnswer: 'Mom',
      recoveryPepper: init.recoveryPepper,
      userId: 'user_alice',
      vaultId: init.vaultId,
      iterations: MIN_KDF_ITERATIONS,
    });

    const setupRes = await handleSetupPasswordVault(
      new NextRequest('http://localhost:3000/api/passwords/setup', {
        method: 'POST',
        headers: { Authorization: `Bearer ${TOKEN_A}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          enrollmentId: init.enrollmentId,
          ...setup,
          enableTotp: false,
        }),
      }),
      deps
    );
    expect(setupRes.status).toBe(201);

    // 2. Legacy single-account payload (raw JSON WITHOUT an `accounts` field) decrypts cleanly
    const legacyEntryId = crypto.randomUUID();
    const legacyIv = crypto.randomBytes(12);
    const legacyAad = new TextEncoder().encode(
      `mediavault:pw-entry:v2:user_alice:${init.vaultId}:${legacyEntryId}`
    );
    const legacyPlain = new TextEncoder().encode(
      JSON.stringify({
        title: 'Chess',
        website: 'https://www.chess.com/home',
        username: 'gabbyyyyyyy',
        password: 'MainChessPassword#1',
        notes: 'Main club notes',
        category: 'other',
      })
    );
    const legacyCt = await globalThis.crypto.subtle.encrypt(
      { name: 'AES-GCM', iv: legacyIv, additionalData: legacyAad },
      key,
      legacyPlain
    );

    const legacyBlob = {
      id: legacyEntryId,
      vaultId: init.vaultId,
      iv: bytesToBase64(new Uint8Array(legacyIv)),
      ciphertext: bytesToBase64(new Uint8Array(legacyCt)),
      version: 2 as const,
    };

    const createLegacyRes = await handleCreatePasswordEntry(
      new NextRequest('http://localhost:3000/api/passwords', {
        method: 'POST',
        headers: { Authorization: `Bearer ${TOKEN_A}`, 'Content-Type': 'application/json' },
        body: JSON.stringify(legacyBlob),
      }),
      deps
    );
    expect(createLegacyRes.status).toBe(201);

    const decodedLegacy = await decryptPasswordEntry(
      key,
      { userId: 'user_alice', vaultId: init.vaultId },
      legacyBlob
    );
    expect(decodedLegacy.title).toBe('Chess');
    expect(decodedLegacy.username).toBe('gabbyyyyyyy');
    expect(decodedLegacy.accounts).toEqual([
      {
        id: 'primary',
        label: '',
        username: 'gabbyyyyyyy',
        password: 'MainChessPassword#1',
        notes: '',
      },
    ]);

    // 3. Append a 2nd Chess account into the SAME uniform card via PATCH with a fresh IV
    const secondAcctId = createVaultAccountId();
    const updatedEnc = await encryptPasswordEntry(
      key,
      { userId: 'user_alice', vaultId: init.vaultId, entryId: legacyEntryId, version: 2 },
      {
        title: decodedLegacy.title,
        website: decodedLegacy.website,
        username: decodedLegacy.username,
        password: decodedLegacy.password,
        notes: decodedLegacy.notes,
        category: decodedLegacy.category,
        accounts: [
          { ...decodedLegacy.accounts![0]!, label: 'Main' },
          {
            id: secondAcctId,
            label: 'Alt',
            username: 'gabby_blitz_alt',
            password: 'AltChessPassword#2',
            notes: 'Blitz practice account',
          },
        ],
      }
    );
    expect(updatedEnc.iv).not.toBe(legacyBlob.iv);

    const updateRes = await handleUpdatePasswordEntry(
      new NextRequest(`http://localhost:3000/api/passwords/${legacyEntryId}`, {
        method: 'PATCH',
        headers: { Authorization: `Bearer ${TOKEN_A}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          vaultId: updatedEnc.vaultId,
          iv: updatedEnc.iv,
          ciphertext: updatedEnc.ciphertext,
          version: updatedEnc.version,
        }),
      }),
      legacyEntryId,
      deps
    );
    expect(updateRes.status).toBe(200);

    // Verify still only 1 Chess card exists in the vault (uniform single box!)
    const listRes = await handleListPasswords(
      new NextRequest('http://localhost:3000/api/passwords?limit=50', {
        headers: { Authorization: `Bearer ${TOKEN_A}` },
      }),
      deps
    );
    expect(listRes.status).toBe(200);
    const listBody = (await listRes.json()) as {
      totalCount: number;
      entries: Array<{ id: string; vaultId: string; iv: string; ciphertext: string; version: number }>;
    };
    expect(listBody.totalCount).toBe(1);
    expect(listBody.entries).toHaveLength(1);

    const decodedMulti = await decryptPasswordEntry(
      key,
      { userId: 'user_alice', vaultId: init.vaultId },
      listBody.entries[0]!
    );
    expect(decodedMulti.username).toBe('gabbyyyyyyy');
    expect(decodedMulti.password).toBe('MainChessPassword#1');
    expect(decodedMulti.accounts).toHaveLength(2);
    expect(decodedMulti.accounts![0]!.label).toBe('Main');
    expect(decodedMulti.accounts![1]).toEqual({
      id: secondAcctId,
      label: 'Alt',
      username: 'gabby_blitz_alt',
      password: 'AltChessPassword#2',
      notes: 'Blitz practice account',
    });

    // 4. Perform a non-destructive Master Passphrase reset and confirm BOTH Chess accounts survive
    const metaRes = await handleGetRecoveryMeta(
      new NextRequest('http://localhost:3000/api/passwords/recovery/meta', {
        headers: { Authorization: `Bearer ${TOKEN_A}` },
      }),
      deps
    );
    const meta = (await metaRes.json()) as {
      recoverySalt: string;
      recoveryIterations: number;
    };
    const recMat = await deriveRecoveryMaterial(
      'mom',
      base64ToBytes(meta.recoverySalt),
      meta.recoveryIterations
    );

    const chalRes = await handleRecoveryChallenge(
      new NextRequest('http://localhost:3000/api/passwords/recovery/challenge', {
        method: 'POST',
        headers: { Authorization: `Bearer ${TOKEN_A}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ method: 'question', proofHash: recMat.proofHash }),
      }),
      deps
    );
    expect(chalRes.status).toBe(200);
    const chal = (await chalRes.json()) as {
      grantId: string;
      vaultId: string;
      recoveryPepper: string;
      recoveryWrappedDek: string;
      recoveryWrappedDekIv: string;
    };

    const { key: recoveredKey, masterEnvelope } = await recoverAndRewrapVaultV2({
      clientWrapSecret: recMat.clientWrapSecret,
      recoveryPepper: chal.recoveryPepper,
      recoveryWrappedDek: chal.recoveryWrappedDek,
      recoveryWrappedDekIv: chal.recoveryWrappedDekIv,
      newPassphrase: 'BrandNewChessPassphrase!99',
      userId: 'user_alice',
      vaultId: chal.vaultId,
      iterations: MIN_KDF_ITERATIONS,
    });
    recMat.clientWrapSecret.fill(0);

    const compRes = await handleRecoveryComplete(
      new NextRequest('http://localhost:3000/api/passwords/recovery/complete', {
        method: 'POST',
        headers: { Authorization: `Bearer ${TOKEN_A}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          grantId: chal.grantId,
          vaultId: chal.vaultId,
          ...masterEnvelope,
        }),
      }),
      deps
    );
    expect(compRes.status).toBe(200);

    const afterReset = await decryptPasswordEntry(
      recoveredKey,
      { userId: 'user_alice', vaultId: init.vaultId },
      listBody.entries[0]!
    );
    expect(afterReset.accounts).toHaveLength(2);
    expect(afterReset.accounts![1]!.username).toBe('gabby_blitz_alt');
    expect(afterReset.accounts![1]!.password).toBe('AltChessPassword#2');

    // 5. Security bounds: reject > MAX_ACCOUNTS_PER_ENTRY and oversized ciphertext payloads
    const tooManyAccounts = Array.from({ length: MAX_ACCOUNTS_PER_ENTRY + 1 }, (_, i) => ({
      id: createVaultAccountId(),
      label: `Acct ${i + 1}`,
      username: `user${i}@chess.com`,
      password: `Pass#${i}12345`,
      notes: '',
    }));
    await expect(
      encryptPasswordEntry(
        recoveredKey,
        { userId: 'user_alice', vaultId: init.vaultId, version: 2 },
        {
          title: 'Chess',
          website: 'https://chess.com',
          username: 'user0@chess.com',
          password: 'Pass#012345',
          notes: '',
          category: 'other',
          accounts: tooManyAccounts,
        }
      )
    ).rejects.toThrow(/at most 10 accounts/i);

    const hugeAccounts = Array.from({ length: MAX_ACCOUNTS_PER_ENTRY }, (_, i) => ({
      id: createVaultAccountId(),
      label: 'L'.repeat(40),
      username: 'u'.repeat(200),
      password: 'p'.repeat(512),
      notes: 'n'.repeat(300) + String(i),
    }));
    await expect(
      encryptPasswordEntry(
        recoveredKey,
        { userId: 'user_alice', vaultId: init.vaultId, version: 2 },
        {
          title: 'T'.repeat(120),
          website: 'https://example.com/' + 'a'.repeat(260),
          username: 'u'.repeat(200),
          password: 'p'.repeat(512),
          notes: 'x'.repeat(2000),
          category: 'other',
          accounts: hugeAccounts,
        }
      )
    ).rejects.toThrow(/encrypted size limit/i);

    // 6. Malformed decrypted JSON resilience + duplicate account ID deduplication
    const malformedId = crypto.randomUUID();
    const malformedIv = crypto.randomBytes(12);
    const malformedAad = new TextEncoder().encode(
      `mediavault:pw-entry:v2:user_alice:${init.vaultId}:${malformedId}`
    );
    const malformedPlain = new TextEncoder().encode(
      JSON.stringify({
        title: 'Chess',
        website: '',
        username: 'fallback',
        password: 'fb',
        notes: '',
        category: 'other',
        accounts: [
          null,
          'not-an-object',
          { id: 'dup', label: 'First', username: 'first_u', password: 'p1', notes: '' },
          { id: 'dup', label: 'Second', username: 'second_u', password: 'p2', notes: '' },
        ],
      })
    );
    const malformedCt = await globalThis.crypto.subtle.encrypt(
      { name: 'AES-GCM', iv: malformedIv, additionalData: malformedAad },
      recoveredKey,
      malformedPlain
    );
    const decodedMalformed = await decryptPasswordEntry(
      recoveredKey,
      { userId: 'user_alice', vaultId: init.vaultId },
      {
        id: malformedId,
        vaultId: init.vaultId,
        iv: bytesToBase64(new Uint8Array(malformedIv)),
        ciphertext: bytesToBase64(new Uint8Array(malformedCt)),
        version: 2,
      }
    );
    expect(decodedMalformed.accounts).toHaveLength(2);
    expect(decodedMalformed.accounts![0]!.id).toBe('dup');
    expect(decodedMalformed.accounts![1]!.id).not.toBe('dup');
    expect(getEntryAccounts({ username: 'only_legacy', password: 'pw' })).toHaveLength(1);
  });
});
