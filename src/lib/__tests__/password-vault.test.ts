import crypto from 'node:crypto';
import { NextRequest } from 'next/server';
import { beforeEach, describe, expect, it } from 'vitest';
import type { PasswordEntryRow, PasswordVaultConfig } from '@/db/schema';
import { AuthError, type TokenVerifier } from '../auth';
import { getTrustedClientIp } from '../http';
import {
  handleCreatePasswordEntry,
  handleDeletePasswordEntry,
  handleListPasswords,
  handleResetPasswordVault,
  handleSetupPasswordVault,
  handleUpdatePasswordEntry,
  type PasswordHandlerDeps,
} from '../password-handlers';
import {
  EntryIdConflictError,
  IvReuseError,
  PasswordLimitExceededError,
  VaultAlreadyConfiguredError,
  VaultEpochMismatchError,
  VaultNotConfiguredError,
  type PasswordRepository,
} from '../password-repo';
import { resetDevRateLimits } from '../rate-limit';
import { passwordEntryCreateSchema } from '../validation';
import {
  base64ToBytes,
  decryptPasswordEntry,
  encryptPasswordEntry,
  generateStrongPassword,
  initializeVaultCrypto,
  MIN_KDF_ITERATIONS,
  sanitizeExternalHttpUrl,
  unlockVaultCrypto,
} from '../vault-crypto';

const TOKEN_A = 'pwtokenaliceaaaaaaaa.bbbbbbbbbbbbbbbbbbbb.cccccccccccccccccccc';
const TOKEN_A_STALE = 'pwtokenalicestaleaaa.bbbbbbbbbbbbbbbbbbbb.cccccccccccccccccccc';
const TOKEN_B = 'pwtokenbobbbbbbbbbbb.eeeeeeeeeeeeeeeeeeee.ffffffffffffffffffff';

const mockVerifyToken: TokenVerifier = async (token) => {
  const nowSec = Math.floor(Date.now() / 1000);
  if (token === TOKEN_A) {
    return { uid: 'user_alice', email: 'alice@example.com', authTime: nowSec - 60 };
  }
  if (token === TOKEN_A_STALE) {
    return { uid: 'user_alice', email: 'alice@example.com', authTime: nowSec - 3600 };
  }
  if (token === TOKEN_B) {
    return { uid: 'user_bob', email: 'bob@example.com', authTime: nowSec - 60 };
  }
  throw new AuthError('Invalid token');
};

function createPasswordHarness(maxEntries = 500) {
  const configs = new Map<string, PasswordVaultConfig>();
  const entries = new Map<string, PasswordEntryRow>();
  let tick = Date.now();

  const repo: PasswordRepository = {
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

    async createVaultConfig(userId, input) {
      if (configs.has(userId)) throw new VaultAlreadyConfiguredError();
      const now = new Date(++tick);
      const row: PasswordVaultConfig = {
        userId,
        ...input,
        createdAt: now,
        updatedAt: now,
      };
      configs.set(userId, row);
      return row;
    },

    async resetVault(userId) {
      configs.delete(userId);
      for (const [id, row] of entries.entries()) {
        if (row.userId === userId) entries.delete(id);
      }
    },

    async createEntry(userId, input) {
      const cfg = configs.get(userId);
      if (!cfg) throw new VaultNotConfiguredError();
      if (cfg.vaultId !== input.vaultId) throw new VaultEpochMismatchError();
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
      if (cfg.vaultId !== input.vaultId) throw new VaultEpochMismatchError();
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
    verifyToken: mockVerifyToken,
    repo,
  };

  return { deps, configs, entries };
}

describe('Zero-Knowledge Password Vault Crypto & API Security', () => {
  beforeEach(() => {
    resetDevRateLimits();
  });

  it('binds AES-256-GCM AAD to userId, vaultId (epoch), entryId, and version', async () => {
    const { key, config } = await initializeVaultCrypto(
      'Correct-Horse-Battery-99!',
      'user_alice',
      MIN_KDF_ITERATIONS
    );

    expect(key.extractable).toBe(false);

    // Wrong passphrase rejected
    await expect(
      unlockVaultCrypto('Wrong-Passphrase-00!', 'user_alice', config)
    ).rejects.toThrow(/Incorrect master passphrase/);

    // Cross-user config transplant rejected
    await expect(
      unlockVaultCrypto('Correct-Horse-Battery-99!', 'user_bob', config)
    ).rejects.toThrow(/Incorrect master passphrase/);

    // Tampered vaultId or version rejected
    await expect(
      unlockVaultCrypto('Correct-Horse-Battery-99!', 'user_alice', {
        ...config,
        vaultId: crypto.randomUUID(),
      })
    ).rejects.toThrow(/Incorrect master passphrase/);

    await expect(
      unlockVaultCrypto('Correct-Horse-Battery-99!', 'user_alice', {
        ...config,
        version: 2,
      })
    ).rejects.toThrow(/Unsupported password vault encryption version/);

    const unlockedKey = await unlockVaultCrypto(
      'Correct-Horse-Battery-99!',
      'user_alice',
      config
    );

    const encrypted = await encryptPasswordEntry(
      unlockedKey,
      { userId: 'user_alice', vaultId: config.vaultId },
      {
        title: 'Facebook',
        website: 'https://facebook.com',
        username: 'alice@example.com',
        password: 'SuperSecretFbPassword!2026',
        notes: 'Backup code stored offline',
        category: 'social',
      }
    );

    expect(encrypted.ciphertext).not.toContain('Facebook');
    expect(encrypted.ciphertext).not.toContain('SuperSecretFbPassword');

    // Legitimate owner + epoch + entryId decrypts cleanly
    const decrypted = await decryptPasswordEntry(
      unlockedKey,
      { userId: 'user_alice', vaultId: config.vaultId },
      encrypted
    );
    expect(decrypted.title).toBe('Facebook');
    expect(decrypted.password).toBe('SuperSecretFbPassword!2026');

    // Cross-user replay fails GCM AAD
    await expect(
      decryptPasswordEntry(unlockedKey, { userId: 'user_bob', vaultId: config.vaultId }, encrypted)
    ).rejects.toThrow();

    // Cross-entry ciphertext swap fails GCM AAD (different entryId!)
    await expect(
      decryptPasswordEntry(
        unlockedKey,
        { userId: 'user_alice', vaultId: config.vaultId },
        { ...encrypted, id: crypto.randomUUID() }
      )
    ).rejects.toThrow();

    // Cross-epoch replay fails GCM AAD (different vaultId!)
    await expect(
      decryptPasswordEntry(
        unlockedKey,
        { userId: 'user_alice', vaultId: crypto.randomUUID() },
        encrypted
      )
    ).rejects.toThrow();
  });

  it('enforces BOLA, epoch checks, IV non-reuse, pagination, body size caps, and reset step-up', async () => {
    const { deps } = createPasswordHarness();
    const { key, config } = await initializeVaultCrypto(
      'Alice-Master-Vault-Key-42!',
      'user_alice',
      MIN_KDF_ITERATIONS
    );

    // Unauthenticated returns 401 without touching DB
    const prevDbUrl = process.env.DATABASE_URL;
    try {
      delete process.env.DATABASE_URL;
      const unauth = await handleListPasswords(
        new NextRequest('http://localhost:3000/api/passwords'),
        { verifyToken: mockVerifyToken }
      );
      expect(unauth.status).toBe(401);
    } finally {
      if (prevDbUrl) process.env.DATABASE_URL = prevDbUrl;
    }

    // Weak KDF iterations & mass assignment rejected (422)
    const weakSetup = await handleSetupPasswordVault(
      new NextRequest('http://localhost:3000/api/passwords/setup', {
        method: 'POST',
        headers: { Authorization: `Bearer ${TOKEN_A}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ ...config, kdfIterations: 1000 }),
      }),
      deps
    );
    expect(weakSetup.status).toBe(422);

    const massAssignSetup = await handleSetupPasswordVault(
      new NextRequest('http://localhost:3000/api/passwords/setup', {
        method: 'POST',
        headers: { Authorization: `Bearer ${TOKEN_A}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ ...config, userId: 'user_bob' }),
      }),
      deps
    );
    expect(massAssignSetup.status).toBe(422);

    // Oversized body rejected before JSON.parse with 413
    const hugeBody = await handleSetupPasswordVault(
      new NextRequest('http://localhost:3000/api/passwords/setup', {
        method: 'POST',
        headers: { Authorization: `Bearer ${TOKEN_A}`, 'Content-Type': 'application/json' },
        body: 'x'.repeat(10_000),
      }),
      deps
    );
    expect(hugeBody.status).toBe(413);

    // Valid setup succeeds (201) and duplicate returns 409
    const setupRes = await handleSetupPasswordVault(
      new NextRequest('http://localhost:3000/api/passwords/setup', {
        method: 'POST',
        headers: { Authorization: `Bearer ${TOKEN_A}`, 'Content-Type': 'application/json' },
        body: JSON.stringify(config),
      }),
      deps
    );
    expect(setupRes.status).toBe(201);
    expect(setupRes.headers.get('cache-control')).toContain('private, no-store');

    // Create 3 entries to verify pagination, IV reuse protection, epoch mismatch, and BOLA
    const enc1 = await encryptPasswordEntry(
      key,
      { userId: 'user_alice', vaultId: config.vaultId },
      {
        title: 'Google',
        website: 'google.com',
        username: 'alice@gmail.com',
        password: 'MyGooglePassword#88',
        notes: '',
        category: 'email',
      }
    );
    const enc2 = await encryptPasswordEntry(
      key,
      { userId: 'user_alice', vaultId: config.vaultId },
      {
        title: 'Facebook',
        website: 'facebook.com',
        username: 'alice.fb',
        password: 'MyFbPassword#99',
        notes: '',
        category: 'social',
      }
    );
    const enc3 = await encryptPasswordEntry(
      key,
      { userId: 'user_alice', vaultId: config.vaultId },
      {
        title: 'GitHub',
        website: 'github.com',
        username: 'alice-dev',
        password: 'MyGhPassword#77',
        notes: '',
        category: 'work',
      }
    );

    // Stale/wrong vaultId rejected with 409 VAULT_EPOCH_MISMATCH
    const wrongEpochRes = await handleCreatePasswordEntry(
      new NextRequest('http://localhost:3000/api/passwords', {
        method: 'POST',
        headers: { Authorization: `Bearer ${TOKEN_A}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ ...enc1, vaultId: crypto.randomUUID() }),
      }),
      deps
    );
    expect(wrongEpochRes.status).toBe(409);

    for (const blob of [enc1, enc2, enc3]) {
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

    // Reusing IV from enc1 on a new entry rejected with 409 IV_REUSE_REJECTED
    const ivReuseCreate = await handleCreatePasswordEntry(
      new NextRequest('http://localhost:3000/api/passwords', {
        method: 'POST',
        headers: { Authorization: `Bearer ${TOKEN_A}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ ...enc2, id: crypto.randomUUID(), iv: enc1.iv }),
      }),
      deps
    );
    expect(ivReuseCreate.status).toBe(409);

    // Reusing same IV on PATCH rejected with 409 IV_REUSE_REJECTED
    const ivReuseUpdate = await handleUpdatePasswordEntry(
      new NextRequest(`http://localhost:3000/api/passwords/${enc1.id}`, {
        method: 'PATCH',
        headers: { Authorization: `Bearer ${TOKEN_A}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          vaultId: enc1.vaultId,
          iv: enc1.iv,
          ciphertext: enc1.ciphertext,
          version: enc1.version,
        }),
      }),
      enc1.id,
      deps
    );
    expect(ivReuseUpdate.status).toBe(409);

    // Metadata-only fetch (limit=0) returns totalCount=3 and 0 entries
    const metaRes = await handleListPasswords(
      new NextRequest('http://localhost:3000/api/passwords?limit=0', {
        headers: { Authorization: `Bearer ${TOKEN_A}` },
      }),
      deps
    );
    const metaJson = (await metaRes.json()) as {
      totalCount: number;
      entries: unknown[];
      nextCursor: string | null;
    };
    expect(metaJson.totalCount).toBe(3);
    expect(metaJson.entries).toHaveLength(0);
    expect(metaJson.nextCursor).toBeNull();

    // Keyset pagination (limit=2 -> 2 entries + nextCursor -> 1 remaining entry)
    const page1Res = await handleListPasswords(
      new NextRequest('http://localhost:3000/api/passwords?limit=2', {
        headers: { Authorization: `Bearer ${TOKEN_A}` },
      }),
      deps
    );
    const page1 = (await page1Res.json()) as {
      entries: Array<{ id: string; userId?: string }>;
      nextCursor: string | null;
      totalCount: number;
    };
    expect(page1.totalCount).toBe(3);
    expect(page1.entries).toHaveLength(2);
    expect(page1.entries[0]?.userId).toBeUndefined();
    expect(page1.nextCursor).toBeTruthy();

    const page2Res = await handleListPasswords(
      new NextRequest(`http://localhost:3000/api/passwords?limit=2&cursor=${page1.nextCursor}`, {
        headers: { Authorization: `Bearer ${TOKEN_A}` },
      }),
      deps
    );
    const page2 = (await page2Res.json()) as {
      entries: Array<{ id: string }>;
      nextCursor: string | null;
    };
    expect(page2.entries).toHaveLength(1);
    expect(page2.nextCursor).toBeNull();

    // BOLA: Bob cannot read, update, or delete Alice's entries
    const bobList = await handleListPasswords(
      new NextRequest('http://localhost:3000/api/passwords', {
        headers: { Authorization: `Bearer ${TOKEN_B}` },
      }),
      deps
    );
    const bobData = (await bobList.json()) as { configured: boolean; entries: unknown[] };
    expect(bobData.configured).toBe(false);
    expect(bobData.entries).toHaveLength(0);

    const enc1Fresh = await encryptPasswordEntry(
      key,
      { userId: 'user_alice', vaultId: config.vaultId, entryId: enc1.id },
      {
        title: 'Google Updated',
        website: 'google.com',
        username: 'alice@gmail.com',
        password: 'MyGooglePassword#8899',
        notes: '',
        category: 'email',
      }
    );

    const bobUpdate = await handleUpdatePasswordEntry(
      new NextRequest(`http://localhost:3000/api/passwords/${enc1.id}`, {
        method: 'PATCH',
        headers: { Authorization: `Bearer ${TOKEN_B}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          vaultId: enc1Fresh.vaultId,
          iv: enc1Fresh.iv,
          ciphertext: enc1Fresh.ciphertext,
          version: enc1Fresh.version,
        }),
      }),
      enc1.id,
      deps
    );
    expect(bobUpdate.status).toBe(409); // Bob has no vault configured

    const bobDelete = await handleDeletePasswordEntry(
      new NextRequest(`http://localhost:3000/api/passwords/${enc1.id}`, {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${TOKEN_B}` },
      }),
      enc1.id,
      deps
    );
    expect(bobDelete.status).toBe(404);

    // Alice updates & deletes cleanly with fresh IV
    const aliceUpdate = await handleUpdatePasswordEntry(
      new NextRequest(`http://localhost:3000/api/passwords/${enc1.id}`, {
        method: 'PATCH',
        headers: { Authorization: `Bearer ${TOKEN_A}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          vaultId: enc1Fresh.vaultId,
          iv: enc1Fresh.iv,
          ciphertext: enc1Fresh.ciphertext,
          version: enc1Fresh.version,
        }),
      }),
      enc1.id,
      deps
    );
    expect(aliceUpdate.status).toBe(200);

    const aliceDelete = await handleDeletePasswordEntry(
      new NextRequest(`http://localhost:3000/api/passwords/${enc1.id}`, {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${TOKEN_A}` },
      }),
      enc1.id,
      deps
    );
    expect(aliceDelete.status).toBe(200);

    // Reset requires recent auth (<= 15m); stale token returns 403 RECENT_AUTH_REQUIRED
    const staleReset = await handleResetPasswordVault(
      new NextRequest('http://localhost:3000/api/passwords/reset', {
        method: 'POST',
        headers: { Authorization: `Bearer ${TOKEN_A_STALE}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ confirmReset: true }),
      }),
      deps
    );
    expect(staleReset.status).toBe(403);

    // Fresh token with confirmReset: true succeeds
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

  it('hardens IP extraction, password generator NaN guard, canonical base64, and URL sanitizer', () => {
    // getTrustedClientIp must ignore spoofed CF-Connecting-IP when TRUST_CF_IP_HEADER is unset
    const req = new NextRequest('http://localhost:3000/api/passwords', {
      headers: {
        'cf-connecting-ip': '198.51.100.99',
        'x-vercel-forwarded-for': '203.0.113.10',
      },
    });
    expect(getTrustedClientIp(req)).toBe('203.0.113.10');

    // Password generator handles valid lengths and guards NaN length cleanly
    const pw = generateStrongPassword({
      length: 24,
      uppercase: true,
      lowercase: true,
      numbers: true,
      symbols: true,
    });
    expect(pw).toHaveLength(24);
    expect(/[A-Z]/.test(pw)).toBe(true);
    expect(/[a-z]/.test(pw)).toBe(true);
    expect(/[0-9]/.test(pw)).toBe(true);
    expect(/[^A-Za-z0-9]/.test(pw)).toBe(true);

    const nanPw = generateStrongPassword({
      length: Number.NaN,
      uppercase: true,
      lowercase: true,
      numbers: true,
      symbols: true,
    });
    expect(nanPw).toHaveLength(20);

    // Canonical base64 rejects non-zero trailing pad bits and garbage characters
    expect(() => base64ToBytes('not!valid!b64!')).toThrow(/Invalid base64/);
    expect(() => base64ToBytes('AAAB==')).toThrow(/Invalid base64/);
    const nonCanonicalEntry = passwordEntryCreateSchema.safeParse({
      id: crypto.randomUUID(),
      vaultId: crypto.randomUUID(),
      iv: 'AAAAAAAAAAAAAAAA', // 12 bytes valid
      ciphertext: 'AAAAAAAAAAAAAAAAAAAAAAAB==', // non-zero pad bits before ==
      version: 1,
    });
    expect(nonCanonicalEntry.success).toBe(false);

    // URL sanitizer blocks XSS schemes, degenerate hosts, and userinfo spoofing
    expect(sanitizeExternalHttpUrl('javascript:alert(1)')).toBeNull();
    expect(sanitizeExternalHttpUrl('data:text/html,<script>alert(1)</script>')).toBeNull();
    expect(sanitizeExternalHttpUrl('vbscript:msgbox(1)')).toBeNull();
    expect(sanitizeExternalHttpUrl('.')).toBeNull();
    expect(sanitizeExternalHttpUrl('..')).toBeNull();
    expect(sanitizeExternalHttpUrl('facebook.com@evil.com')).toBeNull();
    expect(sanitizeExternalHttpUrl('https://user:pass@facebook.com')).toBeNull();
    expect(sanitizeExternalHttpUrl('facebook.com')).toBe('https://facebook.com/');
    expect(sanitizeExternalHttpUrl('https://accounts.google.com/signin')).toBe(
      'https://accounts.google.com/signin'
    );
  });
});
