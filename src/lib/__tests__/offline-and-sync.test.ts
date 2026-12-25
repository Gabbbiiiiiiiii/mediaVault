import crypto from 'node:crypto';
import { NextRequest } from 'next/server';
import { beforeEach, describe, expect, it } from 'vitest';
import type { MediaItem, PasswordEntryRow, PasswordVaultConfig } from '@/db/schema';
import { ApiClientError, R2UploadError } from '../api-client';
import { AuthError, type TokenVerifier } from '../auth';
import { buildR2Key } from '../magic-bytes';
import {
  handleAbortPendingUpload,
  handleCompleteUpload,
  handleUploadUrl,
  type HandlerDeps,
} from '../media-handlers';
import {
  QuotaExceededError,
  UploadIdConflictError,
  type MediaRepository,
} from '../media-repo';
import {
  compactPasswordOutboxRecord,
  mergeEncryptedVaultWithOutbox,
} from '../offline-passwords';
import {
  classifyAuthFailure,
  isOfflineSessionRecordValid,
  OFFLINE_SESSION_TTL_MS,
} from '../offline-session';
import {
  createSafeOfflineDownloadBlob,
  OFFLINE_MAX_FILE_BYTES,
  resolveSafeUploadMime,
  validateFileBeforePrepare,
} from '../offline-upload-validator';
import {
  handleCreatePasswordEntry,
  handleDeletePasswordEntry,
  handleUpdatePasswordEntry,
  type PasswordHandlerDeps,
} from '../password-handlers';
import {
  EntryIdConflictError,
  EntryVersionConflictError,
  IvReuseError,
  VaultEpochMismatchError,
  VaultNotConfiguredError,
  type PasswordRepository,
} from '../password-repo';
import type { R2Storage } from '../r2';
import { resetDevRateLimits } from '../rate-limit';
import {
  computeUploadCapacity,
  DEFAULT_QUOTA_FALLBACK_BYTES,
  MAX_FILES_PER_BATCH_OFFLINE,
  MAX_FILES_PER_BATCH_ONLINE,
  planUploadBatch,
} from '../upload-capacity';
import { bytesToBase64 } from '../vault-crypto';

const JPEG_BYTES = new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46]);
const PDF_BYTES = new TextEncoder().encode('%PDF-1.7\n1 0 obj\n<<>>\nendobj');
const ZIP_BYTES = new Uint8Array([0x50, 0x4b, 0x03, 0x04, 0x14, 0x00, 0x00, 0x00]);
const SVG_SPOOF_BYTES = new TextEncoder().encode('<svg onload="alert(1)"></svg>');
const ELF_BYTES = new Uint8Array([0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01, 0x01, 0x00]);

const TOKEN_A = 'offtokenaliceaaaaaaa.bbbbbbbbbbbbbbbbbbbb.cccccccccccccccccccc';
const TOKEN_B = 'offtokenbobbbbbbbbbb.eeeeeeeeeeeeeeeeeeee.ffffffffffffffffffff';

const verifyToken: TokenVerifier = async (token) => {
  if (token === TOKEN_A) return { uid: 'user_alice', email: 'alice@example.com', isAdmin: false };
  if (token === TOKEN_B) return { uid: 'user_bob', email: 'bob@example.com', isAdmin: false };
  throw new AuthError('Invalid token');
};

function makeFakeFile(name: string, type: string, bytes: Uint8Array, overrideSize?: number) {
  const blob = new Blob([bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer], {
    type,
  });
  return {
    name,
    type,
    size: overrideSize ?? bytes.byteLength,
    slice: (start?: number, end?: number) => blob.slice(start, end),
  };
}

function makeB64(len: number, fill: number): string {
  return bytesToBase64(new Uint8Array(len).fill(fill));
}

describe('Offline Upload Pre-Validation & Serving Separation', () => {
  it('rejects spoofed SVG disguised as JPEG before image decode', async () => {
    const spoof = makeFakeFile('avatar.jpg', 'image/jpeg', SVG_SPOOF_BYTES);
    const res = await validateFileBeforePrepare(spoof);
    expect(res.ok).toBe(false);
  });

  it('rejects disguised ELF executables', async () => {
    const exe = makeFakeFile('notes.txt', 'text/plain', ELF_BYTES);
    const res = await validateFileBeforePrepare(exe);
    expect(res.ok).toBe(false);
  });

  it('resolves empty mobile File.type from allowlisted extensions and verifies magic bytes', async () => {
    expect(resolveSafeUploadMime('report.docx', '')).toBe(
      'application/vnd.openxmlformats-officedocument.wordprocessingml.document'
    );
    expect(resolveSafeUploadMime('photo.jpg', 'image/jpg')).toBe('image/jpeg');
    expect(resolveSafeUploadMime('evil.svg', 'image/svg+xml')).toBeNull();

    const validDocx = makeFakeFile('report.docx', '', ZIP_BYTES);
    const docxRes = await validateFileBeforePrepare(validDocx);
    expect(docxRes.ok).toBe(true);
    if (docxRes.ok) {
      expect(docxRes.category).toBe('file');
    }

    const fakePdf = makeFakeFile('fake.pdf', '', SVG_SPOOF_BYTES);
    const pdfRes = await validateFileBeforePrepare(fakePdf);
    expect(pdfRes.ok).toBe(false);
  });

  it('enforces offline file size cap and filename length limit', async () => {
    const huge = makeFakeFile('huge.jpg', 'image/jpeg', JPEG_BYTES, OFFLINE_MAX_FILE_BYTES + 1);
    const hugeRes = await validateFileBeforePrepare(huge, OFFLINE_MAX_FILE_BYTES);
    expect(hugeRes.ok).toBe(false);

    const longName = makeFakeFile(`${'a'.repeat(260)}.jpg`, 'image/jpeg', JPEG_BYTES);
    const longRes = await validateFileBeforePrepare(longName);
    expect(longRes.ok).toBe(false);
  });

  it('forces application/octet-stream for offline non-media downloads while preserving safe images', () => {
    const pdfBlob = new Blob([PDF_BYTES], { type: 'application/pdf' });
    const safePdf = createSafeOfflineDownloadBlob(pdfBlob, 'application/pdf');
    expect(safePdf.type).toBe('application/octet-stream');

    const imgBlob = new Blob([JPEG_BYTES], { type: 'image/jpeg' });
    const safeImg = createSafeOfflineDownloadBlob(imgBlob, 'image/jpeg');
    expect(safeImg.type).toBe('image/jpeg');
  });
});

describe('Offline Auth Classification & Clock-Rollback Protection', () => {
  it('never classifies revoked/disabled Firebase errors or 401/403 API errors as offline', () => {
    for (const code of [
      'auth/user-disabled',
      'auth/user-token-expired',
      'auth/invalid-user-token',
      'auth/user-not-found',
      'auth/id-token-revoked',
    ]) {
      expect(classifyAuthFailure({ code })).toBe('hard_auth_rejected');
    }
    expect(classifyAuthFailure(new ApiClientError('Unauthorized', 401, 'UNAUTHORIZED'))).toBe(
      'hard_auth_rejected'
    );
    expect(classifyAuthFailure(new ApiClientError('Admin restricted', 403, 'ADMIN_ACCOUNT_RESTRICTED'))).toBe(
      'hard_auth_rejected'
    );
  });

  it('classifies genuine transport errors as network_offline and never confuses R2 403 expiry with auth revocation', () => {
    expect(classifyAuthFailure({ code: 'auth/network-request-failed' })).toBe('network_offline');
    expect(classifyAuthFailure(new TypeError('Failed to fetch'))).toBe('network_offline');
    expect(classifyAuthFailure(new R2UploadError('Expired PUT URL', 403, false))).not.toBe(
      'hard_auth_rejected'
    );
  });

  it('enforces UID match, 7-day TTL, and device clock rollback protection', () => {
    const verifiedAt = 1_700_000_000_000;
    const record = {
      uid: 'user_alice',
      email: 'alice@example.com',
      verifiedAt,
      expiresAt: verifiedAt + OFFLINE_SESSION_TTL_MS,
    };
    expect(isOfflineSessionRecordValid(record, 'user_alice', verifiedAt + 10_000)).toBe(true);
    expect(isOfflineSessionRecordValid(record, 'user_bob', verifiedAt + 10_000)).toBe(false);
    expect(
      isOfflineSessionRecordValid(record, 'user_alice', verifiedAt + OFFLINE_SESSION_TTL_MS + 1)
    ).toBe(false);
    // Clock rolled back 1 hour before verifiedAt -> rejected
    expect(isOfflineSessionRecordValid(record, 'user_alice', verifiedAt - 3_600_000)).toBe(false);
  });
});

describe('Idempotent Media Upload Reservation & Pending Abort', () => {
  beforeEach(() => resetDevRateLimits());

  function createMediaHarness(quotaBytes = 1_000) {
    const rows = new Map<string, MediaItem>();
    const usedByUser = new Map<string, number>();
    const r2Objects = new Map<string, Uint8Array>();
    const deletedKeys: string[] = [];

    const repo: MediaRepository = {
      async reserveUpload(userId, input) {
        const id = input.mediaId ?? crypto.randomUUID();
        const existing = rows.get(id);
        if (existing) {
          if (existing.userId !== userId) throw new UploadIdConflictError();
          if (existing.status !== 'pending') return existing;
          if (existing.fileSize !== input.fileSize || existing.mimeType !== input.mimeType) {
            throw new UploadIdConflictError();
          }
          return existing;
        }
        const used = usedByUser.get(userId) ?? 0;
        if (used + input.fileSize > quotaBytes) throw new QuotaExceededError(used, quotaBytes);
        usedByUser.set(userId, used + input.fileSize);
        const now = new Date();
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
          width: null,
          height: null,
          durationMs: null,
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
        return row && row.userId === userId ? row : null;
      },
      async activateUpload(userId, mediaId, verifiedMime, thumbR2Key) {
        const row = rows.get(mediaId);
        if (!row || row.userId !== userId || row.status !== 'pending') return null;
        const updated: MediaItem = { ...row, status: 'active', verifiedMime, thumbR2Key };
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
      async listMedia() {
        return { items: [], nextCursor: null };
      },
      async applyActionBatch() {
        return [];
      },
      async getTrashItemsForPermanentDelete() {
        return [];
      },
      async finalizePermanentDelete() {
        return 0;
      },
      async getQuotaSummary(userId) {
        return {
          usedBytes: usedByUser.get(userId) ?? 0,
          quotaBytes,
          countsByStatus: { active: 0, archived: 0, deleted: 0 },
          countsByCategory: { image: 0, video: 0, file: 0 },
        };
      },
    };

    const r2: R2Storage = {
      async createPresignedPutUrl({ key }) {
        return `https://r2.test/put/${key}`;
      },
      async createPresignedGetUrl({ key }) {
        return `https://r2.test/get/${key}`;
      },
      async headObject(key) {
        const b = r2Objects.get(key);
        return b ? { contentLength: b.byteLength, contentType: 'image/jpeg' } : null;
      },
      async readObjectHeadBytes(key) {
        return r2Objects.get(key) ?? new Uint8Array();
      },
      async deleteObjects(keys) {
        for (const k of keys) {
          r2Objects.delete(k);
          deletedKeys.push(k);
        }
      },
    };

    const deps: HandlerDeps = {
      verifyToken,
      repo,
      r2,
      triggerThumbnail: async () => undefined,
    };

    return { deps, usedByUser, r2Objects, deletedKeys };
  }

  it('reuses pending reservation without double-charging quota and detects prior completion', async () => {
    const h = createMediaHarness(100);
    const mediaId = crypto.randomUUID();
    const payload = {
      mediaId,
      fileName: 'photo.jpg',
      mimeType: 'image/jpeg',
      fileSize: 60,
    };

    const req1 = new NextRequest('https://app.test/api/media/upload-url', {
      method: 'POST',
      headers: { Authorization: `Bearer ${TOKEN_A}`, 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    const res1 = await handleUploadUrl(req1, h.deps);
    expect(res1.status).toBe(201);
    expect(h.usedByUser.get('user_alice')).toBe(60);

    // Retry with same mediaId (would exceed 100-byte quota if double-charged!)
    const req2 = new NextRequest('https://app.test/api/media/upload-url', {
      method: 'POST',
      headers: { Authorization: `Bearer ${TOKEN_A}`, 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    const res2 = await handleUploadUrl(req2, h.deps);
    expect(res2.status).toBe(201);
    expect(h.usedByUser.get('user_alice')).toBe(60);

    // Cross-user mediaId collision must be rejected with 409
    const reqBob = new NextRequest('https://app.test/api/media/upload-url', {
      method: 'POST',
      headers: { Authorization: `Bearer ${TOKEN_B}`, 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    const resBob = await handleUploadUrl(reqBob, h.deps);
    expect(resBob.status).toBe(409);

    // Complete upload, then retry upload-url -> returns alreadyCompleted: true
    const bytes60 = new Uint8Array(60);
    bytes60.set(JPEG_BYTES, 0);
    h.r2Objects.set(buildR2Key('user_alice', mediaId, 'original'), bytes60);
    const completeReq = new NextRequest('https://app.test/api/media/complete', {
      method: 'POST',
      headers: { Authorization: `Bearer ${TOKEN_A}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ mediaId }),
    });
    const completeRes = await handleCompleteUpload(completeReq, h.deps);
    expect(completeRes.status).toBe(200);

    const req3 = new NextRequest('https://app.test/api/media/upload-url', {
      method: 'POST',
      headers: { Authorization: `Bearer ${TOKEN_A}`, 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    const res3 = await handleUploadUrl(req3, h.deps);
    expect(res3.status).toBe(200);
    const body3 = (await res3.json()) as { alreadyCompleted?: boolean };
    expect(body3.alreadyCompleted).toBe(true);
  });

  it('aborts owned pending uploads and refunds quota while blocking cross-user abort (BOLA)', async () => {
    const h = createMediaHarness(100);
    const mediaId = crypto.randomUUID();
    await handleUploadUrl(
      new NextRequest('https://app.test/api/media/upload-url', {
        method: 'POST',
        headers: { Authorization: `Bearer ${TOKEN_A}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          mediaId,
          fileName: 'photo.jpg',
          mimeType: 'image/jpeg',
          fileSize: 80,
        }),
      }),
      h.deps
    );
    expect(h.usedByUser.get('user_alice')).toBe(80);

    // Bob cannot abort Alice's pending upload
    const bobAbort = await handleAbortPendingUpload(
      new NextRequest(`https://app.test/api/media/pending/${mediaId}`, {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${TOKEN_B}` },
      }),
      mediaId,
      h.deps
    );
    expect(bobAbort.status).toBe(404);
    expect(h.usedByUser.get('user_alice')).toBe(80);

    // Alice aborts -> R2 cleaned & quota refunded to 0
    const aliceAbort = await handleAbortPendingUpload(
      new NextRequest(`https://app.test/api/media/pending/${mediaId}`, {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${TOKEN_A}` },
      }),
      mediaId,
      h.deps
    );
    expect(aliceAbort.status).toBe(200);
    expect(h.usedByUser.get('user_alice')).toBe(0);
    expect(h.deletedKeys).toContain(buildR2Key('user_alice', mediaId, 'original'));
  });
});

describe('Password Vault Offline Outbox Compaction, Overlay, Conflict & Epoch Protection', () => {
  beforeEach(() => resetDevRateLimits());

  it('compacts offline password outbox mutations safely including in-flight delete race', () => {
    const vaultId = crypto.randomUUID();
    const entryId = crypto.randomUUID();
    const blob1 = { id: entryId, vaultId, iv: makeB64(12, 1), ciphertext: makeB64(32, 2), version: 2 as const };
    const blob2 = { id: entryId, vaultId, iv: makeB64(12, 3), ciphertext: makeB64(32, 4), version: 2 as const };

    // create -> update collapses into create with revision 2
    const created = compactPasswordOutboxRecord(null, {
      userId: 'user_alice',
      vaultId,
      vaultVersion: 2,
      entryId,
      op: 'create',
      blob: blob1,
      nowIso: '2026-01-01T00:00:00.000Z',
    });
    expect(created?.op).toBe('create');
    expect(created?.revision).toBe(1);

    const updatedCreate = compactPasswordOutboxRecord(created, {
      userId: 'user_alice',
      vaultId,
      vaultVersion: 2,
      entryId,
      op: 'update',
      blob: blob2,
      nowIso: '2026-01-01T00:01:00.000Z',
    });
    expect(updatedCreate?.op).toBe('create');
    expect(updatedCreate?.revision).toBe(2);
    expect(updatedCreate?.blob?.iv).toBe(blob2.iv);

    // create + delete while NOT syncing drops cleanly
    const dropped = compactPasswordOutboxRecord(updatedCreate, {
      userId: 'user_alice',
      vaultId,
      vaultVersion: 2,
      entryId,
      op: 'delete',
      nowIso: '2026-01-01T00:02:00.000Z',
    });
    expect(dropped).toBeNull();

    // create + delete while IN-FLIGHT (`syncStatus === 'syncing'`) MUST become `delete` so POST cannot resurrect
    const syncingCreate = { ...updatedCreate!, syncStatus: 'syncing' as const };
    const safeDelete = compactPasswordOutboxRecord(syncingCreate, {
      userId: 'user_alice',
      vaultId,
      vaultVersion: 2,
      entryId,
      op: 'delete',
      nowIso: '2026-01-01T00:02:00.000Z',
    });
    expect(safeDelete?.op).toBe('delete');
    expect(safeDelete?.revision).toBe(3);

    // update + update preserves original baseIv
    const origIv = makeB64(12, 9);
    const upd1 = compactPasswordOutboxRecord(null, {
      userId: 'user_alice',
      vaultId,
      vaultVersion: 2,
      entryId,
      op: 'update',
      baseIv: origIv,
      blob: blob1,
      nowIso: '2026-01-01T00:00:00.000Z',
    });
    const upd2 = compactPasswordOutboxRecord(upd1, {
      userId: 'user_alice',
      vaultId,
      vaultVersion: 2,
      entryId,
      op: 'update',
      blob: blob2,
      nowIso: '2026-01-01T00:01:00.000Z',
    });
    expect(upd2?.baseIv).toBe(origIv);
    expect(upd2?.blob?.iv).toBe(blob2.iv);
    expect(upd2?.revision).toBe(2);
  });

  it('merges encrypted vault cache with outbox at read time without mutating server snapshot', () => {
    const vaultId = crypto.randomUUID();
    const id1 = crypto.randomUUID();
    const id2 = crypto.randomUUID();
    const id3 = crypto.randomUUID();

    const cache = {
      userId: 'user_alice',
      configured: true,
      config: {
        vaultId,
        kdfSalt: makeB64(16, 1),
        kdfIterations: 600_000,
        verifierIv: makeB64(12, 2),
        verifierCiphertext: makeB64(32, 3),
        masterWrappedDek: makeB64(48, 4),
        masterWrappedDekIv: makeB64(12, 5),
        recoverable: true,
        questionRecoveryAvailable: true,
        totpRecoveryAvailable: false,
        totpNeedsSync: false,
        recoveryQuestion: 'Pet?',
        totpEnabled: false,
        version: 2,
      },
      entries: [
        {
          id: id1,
          vaultId,
          iv: makeB64(12, 10),
          ciphertext: makeB64(32, 11),
          version: 2,
          createdAt: '2026-01-01T00:00:00.000Z',
          updatedAt: '2026-01-01T00:00:00.000Z',
        },
        {
          id: id2,
          vaultId,
          iv: makeB64(12, 12),
          ciphertext: makeB64(32, 13),
          version: 2,
          createdAt: '2026-01-01T00:00:00.000Z',
          updatedAt: '2026-01-01T00:00:00.000Z',
        },
      ],
      totalCount: 2,
      syncedAt: Date.now(),
    };

    const opEdit1 = compactPasswordOutboxRecord(null, {
      userId: 'user_alice',
      vaultId,
      vaultVersion: 2,
      entryId: id1,
      op: 'update',
      baseIv: makeB64(12, 10),
      blob: { id: id1, vaultId, iv: makeB64(12, 20), ciphertext: makeB64(32, 21), version: 2 },
      nowIso: '2026-01-01T01:00:00.000Z',
    })!;
    const opDel2 = compactPasswordOutboxRecord(null, {
      userId: 'user_alice',
      vaultId,
      vaultVersion: 2,
      entryId: id2,
      op: 'delete',
      nowIso: '2026-01-01T01:01:00.000Z',
    })!;
    const opCreate3 = compactPasswordOutboxRecord(null, {
      userId: 'user_alice',
      vaultId,
      vaultVersion: 2,
      entryId: id3,
      op: 'create',
      blob: { id: id3, vaultId, iv: makeB64(12, 30), ciphertext: makeB64(32, 31), version: 2 },
      nowIso: '2026-01-01T01:02:00.000Z',
    })!;

    const merged = mergeEncryptedVaultWithOutbox(cache, [opEdit1, opDel2, opCreate3]);
    expect(merged.entries.map((e) => e.id)).toEqual([id3, id1]);
    expect(merged.entries[1]?.iv).toBe(makeB64(12, 20));
    // Original server snapshot remained untouched
    expect(cache.entries[0]?.iv).toBe(makeB64(12, 10));
    expect(cache.entries).toHaveLength(2);
  });

  it('supports idempotent password retries, expectedIv conflicts, and epoch-bound deletes in handlers', async () => {
    const vaultId = crypto.randomUUID();
    const entryId = crypto.randomUUID();
    const entries = new Map<string, PasswordEntryRow>();
    const cfg: PasswordVaultConfig = {
      userId: 'user_alice',
      vaultId,
      kdfSalt: makeB64(16, 1),
      kdfIterations: 600_000,
      verifierIv: makeB64(12, 99),
      verifierCiphertext: makeB64(32, 99),
      masterWrappedDek: makeB64(48, 99),
      masterWrappedDekIv: makeB64(12, 98),
      dekCommitmentMac: makeB64(32, 97),
      recoveryQuestion: 'Pet?',
      recoverySalt: makeB64(16, 96),
      recoveryIterations: 600_000,
      recoveryProofMac: makeB64(32, 95),
      recoveryPepperEnc: 'enc',
      recoveryWrappedDek: makeB64(48, 94),
      recoveryWrappedDekIv: makeB64(12, 93),
      totpEnabled: false,
      totpSecretEnc: null,
      totpLastUsedStep: null,
      totpWrapKeyEnc: null,
      totpWrappedDek: null,
      totpWrappedDekIv: null,
      version: 2,
      createdAt: new Date(),
      updatedAt: new Date(),
    };

    const repo = {
      async createEntry(userId, input) {
        const existing = entries.get(input.id);
        if (existing && existing.userId === userId && existing.vaultId === input.vaultId) {
          if (
            existing.iv === input.iv &&
            existing.ciphertext === input.ciphertext &&
            existing.version === input.version
          ) {
            return existing;
          }
          if (existing.iv === input.iv) throw new IvReuseError();
          throw new EntryIdConflictError();
        }
        const now = new Date();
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
      async updateEntry(userId, id, input) {
        const existing = entries.get(id);
        if (!existing || existing.userId !== userId || existing.vaultId !== input.vaultId) {
          return null;
        }
        if (
          existing.iv === input.iv &&
          existing.ciphertext === input.ciphertext &&
          existing.version === input.version
        ) {
          return existing;
        }
        if (existing.iv === input.iv) throw new IvReuseError();
        if (input.expectedIv && existing.iv !== input.expectedIv) {
          throw new EntryVersionConflictError(existing);
        }
        const updated: PasswordEntryRow = {
          ...existing,
          iv: input.iv,
          ciphertext: input.ciphertext,
          version: input.version,
          updatedAt: new Date(),
        };
        entries.set(id, updated);
        return updated;
      },
      async deleteEntry(userId, id, epoch) {
        if (epoch) {
          if (!cfg) throw new VaultNotConfiguredError();
          if (cfg.vaultId !== epoch.vaultId || cfg.version !== epoch.version) {
            throw new VaultEpochMismatchError();
          }
        }
        const existing = entries.get(id);
        if (!existing || existing.userId !== userId) return false;
        entries.delete(id);
        return true;
      },
    } as PasswordRepository;

    const deps: PasswordHandlerDeps = { verifyToken, repo };
    const iv1 = makeB64(12, 1);
    const ct1 = makeB64(32, 2);

    // 1. Create + idempotent retry with identical payload succeeds
    const createBody = JSON.stringify({ id: entryId, vaultId, iv: iv1, ciphertext: ct1, version: 2 });
    const c1 = await handleCreatePasswordEntry(
      new NextRequest('https://app.test/api/passwords', {
        method: 'POST',
        headers: { Authorization: `Bearer ${TOKEN_A}`, 'Content-Type': 'application/json' },
        body: createBody,
      }),
      deps
    );
    expect(c1.status).toBe(201);

    const c2 = await handleCreatePasswordEntry(
      new NextRequest('https://app.test/api/passwords', {
        method: 'POST',
        headers: { Authorization: `Bearer ${TOKEN_A}`, 'Content-Type': 'application/json' },
        body: createBody,
      }),
      deps
    );
    expect(c2.status).toBe(201);

    // 2. PATCH with stale expectedIv returns 409 ENTRY_VERSION_CONFLICT + serverEntry
    const conflictRes = await handleUpdatePasswordEntry(
      new NextRequest(`https://app.test/api/passwords/${entryId}`, {
        method: 'PATCH',
        headers: { Authorization: `Bearer ${TOKEN_A}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          vaultId,
          iv: makeB64(12, 5),
          ciphertext: makeB64(32, 6),
          version: 2,
          expectedIv: makeB64(12, 77),
        }),
      }),
      entryId,
      deps
    );
    expect(conflictRes.status).toBe(409);
    const conflictJson = (await conflictRes.json()) as {
      error?: { code?: string };
      serverEntry?: { iv?: string };
    };
    expect(conflictJson.error?.code).toBe('ENTRY_VERSION_CONFLICT');
    expect(conflictJson.serverEntry?.iv).toBe(iv1);

    // 3. DELETE with stale v1 version on upgraded v2 vault returns 409 VAULT_EPOCH_MISMATCH
    const staleDel = await handleDeletePasswordEntry(
      new NextRequest(
        `https://app.test/api/passwords/${entryId}?vaultId=${vaultId}&version=1`,
        {
          method: 'DELETE',
          headers: { Authorization: `Bearer ${TOKEN_A}` },
        }
      ),
      entryId,
      deps
    );
    expect(staleDel.status).toBe(409);
    expect(entries.has(entryId)).toBe(true);

    // 4. DELETE with matching v2 epoch succeeds
    const validDel = await handleDeletePasswordEntry(
      new NextRequest(
        `https://app.test/api/passwords/${entryId}?vaultId=${vaultId}&version=2`,
        {
          method: 'DELETE',
          headers: { Authorization: `Bearer ${TOKEN_A}` },
        }
      ),
      entryId,
      deps
    );
    expect(validDel.status).toBe(200);
    expect(entries.has(entryId)).toBe(false);
  });
});

describe('Storage Quota Capacity Estimator & Safe Batch Planner', () => {
  it('computes remaining storage and estimated photo/video/file counts for a 10 GB quota', () => {
    const cap = computeUploadCapacity({
      usedBytes: 2_000_000_000,
      quotaBytes: DEFAULT_QUOTA_FALLBACK_BYTES,
      queuedOfflineBytes: 500_000_000,
    });
    expect(cap.effectiveUsedBytes).toBe(2_500_000_000);
    expect(cap.remainingBytes).toBe(DEFAULT_QUOTA_FALLBACK_BYTES - 2_500_000_000);
    expect(cap.isFull).toBe(false);
    expect(cap.isAlmostFull).toBe(false);
    expect(cap.estimatedPhotos).toBeGreaterThan(3_000);
    expect(cap.estimatedVideos).toBeGreaterThan(150);
    expect(cap.estimatedFiles).toBeGreaterThan(1_500);

    const fullCap = computeUploadCapacity({
      usedBytes: DEFAULT_QUOTA_FALLBACK_BYTES,
      quotaBytes: DEFAULT_QUOTA_FALLBACK_BYTES,
    });
    expect(fullCap.isFull).toBe(true);
    expect(fullCap.remainingBytes).toBe(0);
    expect(fullCap.estimatedPhotos).toBe(0);
  });

  it('caps massive 6,000-image selections to safe batch limits and flags quota overruns', () => {
    const sixThousandImages = Array.from({ length: 6_000 }, () => ({ size: 3_000_000 })); // 18 GB total
    const onlinePlan = planUploadBatch(sixThousandImages, {
      remainingBytes: DEFAULT_QUOTA_FALLBACK_BYTES,
      isOnline: true,
    });
    expect(onlinePlan.exceedsBatchCap).toBe(true);
    expect(onlinePlan.acceptedFiles).toHaveLength(MAX_FILES_PER_BATCH_ONLINE);
    expect(onlinePlan.skippedForBatchCap).toBe(6_000 - MAX_FILES_PER_BATCH_ONLINE);
    expect(onlinePlan.exceedsRemainingQuota).toBe(true);
    expect(onlinePlan.quotaBlockedAll).toBe(false);

    const offlinePlan = planUploadBatch(sixThousandImages, {
      remainingBytes: DEFAULT_QUOTA_FALLBACK_BYTES,
      isOnline: false,
    });
    expect(offlinePlan.acceptedFiles).toHaveLength(MAX_FILES_PER_BATCH_OFFLINE);

    const blockedPlan = planUploadBatch(sixThousandImages, {
      remainingBytes: 0,
      isOnline: true,
    });
    expect(blockedPlan.quotaBlockedAll).toBe(true);
    expect(blockedPlan.acceptedFiles).toHaveLength(0);
  });
});
