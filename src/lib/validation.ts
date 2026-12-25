import { z } from 'zod';
import { ALL_ALLOWED_MIMES } from './magic-bytes';

export const DEFAULT_MAX_UPLOAD_BYTES = 524_288_000; // 500 MB
export const MAX_THUMB_UPLOAD_BYTES = 2_097_152; // 2 MB

export function getMaxUploadBytes(): number {
  const parsed = Number(process.env.MAX_UPLOAD_BYTES);
  return Number.isSafeInteger(parsed) && parsed > 0 ? parsed : DEFAULT_MAX_UPLOAD_BYTES;
}

export function getDefaultUserQuotaBytes(): number {
  const parsed = Number(process.env.DEFAULT_USER_QUOTA_BYTES);
  return Number.isSafeInteger(parsed) && parsed > 0 ? parsed : 10_737_418_240; // 10 GB
}

export const uploadUrlRequestSchema = z
  .object({
    mediaId: z.string().uuid().optional(),
    fileName: z.string().trim().min(1).max(255),
    mimeType: z
      .string()
      .trim()
      .toLowerCase()
      .refine((v) => ALL_ALLOWED_MIMES.has(v), {
        message: 'Unsupported or disallowed file type',
      }),
    fileSize: z
      .number()
      .int()
      .positive()
      .refine((n) => n <= getMaxUploadBytes(), {
        message: 'File exceeds maximum upload size limit',
      }),
    width: z.number().int().positive().max(65_535).optional(),
    height: z.number().int().positive().max(65_535).optional(),
    durationMs: z.number().int().nonnegative().max(86_400_000).optional(),
    thumbSize: z.number().int().positive().max(MAX_THUMB_UPLOAD_BYTES).optional(),
  })
  .strict();

export const completeUploadSchema = z
  .object({
    mediaId: z.string().uuid(),
    uploadedThumb: z.boolean().optional(),
  })
  .strict();

export const listMediaQuerySchema = z.object({
  status: z.enum(['active', 'archived', 'deleted']).default('active'),
  category: z.enum(['image', 'video', 'file']).optional(),
  sort: z.enum(['newest', 'largest']).default('newest'),
  cursor: z.string().max(512).optional(),
  limit: z.coerce.number().int().min(1).max(50).default(50),
});

export const mediaActionSchema = z.enum([
  'archive',
  'unarchive',
  'trash',
  'restore',
  'permanent_delete',
]);

export const mutateSingleSchema = z
  .object({
    action: mediaActionSchema,
  })
  .strict();

export const mutateBatchSchema = z
  .object({
    ids: z.array(z.string().uuid()).min(1).max(100),
    action: mediaActionSchema,
  })
  .strict();

export const mediaIdParamSchema = z.string().uuid();

export const MIN_ADMIN_USER_QUOTA_BYTES = 10_485_760; // 10 MB
export const MAX_ADMIN_USER_QUOTA_BYTES = 10_995_116_277_760; // 10 TB

export const firebaseUidParamSchema = z
  .string()
  .min(1)
  .max(128)
  .regex(/^[A-Za-z0-9_.:|@-]+$/, 'Invalid user identifier');

export const adminUpdateQuotaSchema = z
  .object({
    quotaBytes: z
      .number()
      .int()
      .min(MIN_ADMIN_USER_QUOTA_BYTES, 'Minimum quota is 10 MB')
      .max(MAX_ADMIN_USER_QUOTA_BYTES, 'Maximum quota is 10 TB'),
  })
  .strict();

export const adminUpdateStatusSchema = z
  .object({
    disabled: z.boolean(),
  })
  .strict();

export const MAX_PASSWORD_ENTRIES_PER_USER = 500;
export const MAX_PASSWORD_PAGE_SIZE = 100;

// Canonical RFC 4648 base64: rejects non-zero trailing padding bits before `=` or `==`
const CANONICAL_BASE64_PATTERN =
  /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}[AEIMQUYcgkosw048]=|[A-Za-z0-9+/][AQgw]==)?$/;

function decodedBase64ByteLength(b64: string): number {
  if (b64.length === 0 || b64.length % 4 !== 0 || !CANONICAL_BASE64_PATTERN.test(b64)) {
    return -1;
  }
  const padding = b64.endsWith('==') ? 2 : b64.endsWith('=') ? 1 : 0;
  return (b64.length / 4) * 3 - padding;
}

const base64IvSchema = z
  .string()
  .min(16)
  .max(32)
  .refine((v) => decodedBase64ByteLength(v) === 12, {
    message: 'IV must be a canonical 12-byte base64 nonce',
  });

const base64SaltSchema = z
  .string()
  .min(20)
  .max(64)
  .refine((v) => {
    const len = decodedBase64ByteLength(v);
    return len >= 16 && len <= 32;
  }, {
    message: 'Salt must be 16 to 32 bytes canonical base64',
  });

// Capped at 16,384 base64 chars (~12.2 KB ciphertext) so 100 paginated entries stay well below Vercel's 4.5 MB cap
const base64CiphertextSchema = z
  .string()
  .min(24)
  .max(16_384)
  .refine((v) => decodedBase64ByteLength(v) >= 17, {
    message: 'Invalid encrypted ciphertext payload',
  });

const base64ProofHashSchema = z
  .string()
  .min(40)
  .max(64)
  .refine((v) => decodedBase64ByteLength(v) === 32, {
    message: 'Recovery proof must be a canonical 32-byte base64 hash',
  });

// AES-256-GCM wrapped 32-byte DEK = 32B ciphertext + 16B GCM auth tag = exact 48 bytes
const base64WrappedDekSchema = z
  .string()
  .min(60)
  .max(96)
  .refine((v) => decodedBase64ByteLength(v) === 48, {
    message: 'Wrapped DEK must be a canonical 48-byte AES-GCM envelope',
  });

const base64VerifierCiphertextSchema = z
  .string()
  .min(24)
  .max(2048)
  .refine((v) => decodedBase64ByteLength(v) >= 17, {
    message: 'Invalid verifier ciphertext',
  });

const recoveryQuestionSchema = z
  .string()
  .trim()
  .min(5, 'Recovery question must be at least 5 characters')
  .max(160, 'Recovery question must be at most 160 characters');

const totpCodeSchema = z
  .string()
  .trim()
  .transform((v) => v.replace(/[\s-]+/g, ''))
  .refine((v) => /^\d{6}$/.test(v), {
    message: 'Authenticator code must be 6 digits',
  });

export const passwordSetupInitSchema = z
  .object({
    mode: z.enum(['setup', 'upgrade', 'update_recovery']).default('setup'),
  })
  .strict();

function validateRecoveryMethods(
  d: {
    enableQuestion: boolean;
    recoveryQuestion?: string;
    recoverySalt?: string;
    recoveryIterations?: number;
    proofHash?: string;
    recoveryWrappedDek?: string;
    recoveryWrappedDekIv?: string;
    enableTotp: boolean;
    totpCode?: string;
    totpWrappedDek?: string;
    totpWrappedDekIv?: string;
  },
  ctx: z.RefinementCtx
) {
  if (!d.enableQuestion && !d.enableTotp) {
    ctx.addIssue({
      code: 'custom',
      message: 'Enable at least one recovery option (Recovery Question or Microsoft Authenticator)',
    });
  }
  if (d.enableQuestion) {
    if (
      !d.recoveryQuestion ||
      !d.recoverySalt ||
      !d.recoveryIterations ||
      !d.proofHash ||
      !d.recoveryWrappedDek ||
      !d.recoveryWrappedDekIv
    ) {
      ctx.addIssue({
        code: 'custom',
        message: 'Complete your Recovery Question and answer to enable Recovery Question reset',
      });
    }
  }
  if (d.enableTotp) {
    if (!d.totpCode || !d.totpWrappedDek || !d.totpWrappedDekIv) {
      ctx.addIssue({
        code: 'custom',
        message:
          'Enter the 6-digit code from Microsoft Authenticator to enable Authenticator recovery',
      });
    }
  }
}

export const passwordVaultSetupV2Schema = z
  .object({
    enrollmentId: z.string().uuid(),
    vaultId: z.string().uuid(),
    kdfSalt: base64SaltSchema,
    kdfIterations: z.number().int().min(310_000).max(2_000_000),
    verifierIv: base64IvSchema,
    verifierCiphertext: base64VerifierCiphertextSchema,
    masterWrappedDek: base64WrappedDekSchema,
    masterWrappedDekIv: base64IvSchema,
    dekProof: base64ProofHashSchema,
    enableQuestion: z.boolean().default(true),
    recoveryQuestion: recoveryQuestionSchema.optional(),
    recoverySalt: base64SaltSchema.optional(),
    recoveryIterations: z.number().int().min(310_000).max(2_000_000).optional(),
    proofHash: base64ProofHashSchema.optional(),
    recoveryWrappedDek: base64WrappedDekSchema.optional(),
    recoveryWrappedDekIv: base64IvSchema.optional(),
    enableTotp: z.boolean(),
    totpCode: totpCodeSchema.optional(),
    totpWrappedDek: base64WrappedDekSchema.optional(),
    totpWrappedDekIv: base64IvSchema.optional(),
    version: z.literal(2),
  })
  .strict()
  .superRefine(validateRecoveryMethods);

// All new Password Vaults MUST be created with v2 recoverable Envelope Encryption
export const passwordVaultSetupSchema = passwordVaultSetupV2Schema;

export const passwordRecoveryChallengeSchema = z
  .object({
    method: z.enum(['question', 'totp']).default('question'),
    proofHash: base64ProofHashSchema.optional(),
    totpCode: totpCodeSchema.optional(),
  })
  .strict()
  .superRefine((d, ctx) => {
    if (d.method === 'question' && !d.proofHash) {
      ctx.addIssue({
        code: 'custom',
        message: 'Enter your recovery answer to verify with your Personal Recovery Question',
      });
    }
    if (d.method === 'totp' && !d.totpCode) {
      ctx.addIssue({
        code: 'custom',
        message: 'Enter the 6-digit code from Microsoft Authenticator',
      });
    }
  });

export const passwordRecoveryCompleteSchema = z
  .object({
    grantId: z.string().uuid(),
    vaultId: z.string().uuid(),
    kdfSalt: base64SaltSchema,
    kdfIterations: z.number().int().min(310_000).max(2_000_000),
    verifierIv: base64IvSchema,
    verifierCiphertext: base64VerifierCiphertextSchema,
    masterWrappedDek: base64WrappedDekSchema,
    masterWrappedDekIv: base64IvSchema,
    dekProof: base64ProofHashSchema,
  })
  .strict();

export const passwordRecoverySettingsSchema = z
  .object({
    enrollmentId: z.string().uuid(),
    vaultId: z.string().uuid(),
    dekProof: base64ProofHashSchema,
    currentTotpCode: totpCodeSchema.optional(),
    enableQuestion: z.boolean().default(true),
    recoveryQuestion: recoveryQuestionSchema.optional(),
    recoverySalt: base64SaltSchema.optional(),
    recoveryIterations: z.number().int().min(310_000).max(2_000_000).optional(),
    proofHash: base64ProofHashSchema.optional(),
    recoveryWrappedDek: base64WrappedDekSchema.optional(),
    recoveryWrappedDekIv: base64IvSchema.optional(),
    enableTotp: z.boolean(),
    totpCode: totpCodeSchema.optional(),
    totpWrappedDek: base64WrappedDekSchema.optional(),
    totpWrappedDekIv: base64IvSchema.optional(),
  })
  .strict()
  .superRefine(validateRecoveryMethods);

export const passwordVaultUpgradeV2Schema = z
  .object({
    enrollmentId: z.string().uuid(),
    vaultId: z.string().uuid(),
    kdfSalt: base64SaltSchema,
    kdfIterations: z.number().int().min(310_000).max(2_000_000),
    verifierIv: base64IvSchema,
    verifierCiphertext: base64VerifierCiphertextSchema,
    masterWrappedDek: base64WrappedDekSchema,
    masterWrappedDekIv: base64IvSchema,
    dekProof: base64ProofHashSchema,
    enableQuestion: z.boolean().default(true),
    recoveryQuestion: recoveryQuestionSchema.optional(),
    recoverySalt: base64SaltSchema.optional(),
    recoveryIterations: z.number().int().min(310_000).max(2_000_000).optional(),
    proofHash: base64ProofHashSchema.optional(),
    recoveryWrappedDek: base64WrappedDekSchema.optional(),
    recoveryWrappedDekIv: base64IvSchema.optional(),
    enableTotp: z.boolean(),
    totpCode: totpCodeSchema.optional(),
    totpWrappedDek: base64WrappedDekSchema.optional(),
    totpWrappedDekIv: base64IvSchema.optional(),
    version: z.literal(2),
    entries: z
      .array(
        z
          .object({
            id: z.string().uuid(),
            iv: base64IvSchema,
            ciphertext: base64CiphertextSchema,
            version: z.literal(2),
          })
          .strict()
      )
      .max(MAX_PASSWORD_ENTRIES_PER_USER),
  })
  .strict()
  .superRefine(validateRecoveryMethods);

export const passwordEntryCreateSchema = z
  .object({
    id: z.string().uuid(),
    vaultId: z.string().uuid(),
    iv: base64IvSchema,
    ciphertext: base64CiphertextSchema,
    version: z.union([z.literal(1), z.literal(2)]),
  })
  .strict();

export const passwordEntryUpdateSchema = z
  .object({
    vaultId: z.string().uuid(),
    iv: base64IvSchema,
    ciphertext: base64CiphertextSchema,
    version: z.union([z.literal(1), z.literal(2)]),
    expectedIv: base64IvSchema.optional(),
  })
  .strict();

export const passwordDeleteQuerySchema = z.object({
  vaultId: z.string().uuid().optional(),
  version: z.coerce.number().int().min(1).max(2).optional(),
});

export const passwordVaultResetSchema = z
  .object({
    confirmReset: z.literal(true),
  })
  .strict();

export const listPasswordsQuerySchema = z.object({
  limit: z.coerce.number().int().min(0).max(MAX_PASSWORD_PAGE_SIZE).default(MAX_PASSWORD_PAGE_SIZE),
  cursor: z.string().max(512).optional(),
});

export const passwordCursorSchema = z.object({
  updatedAt: z.string().datetime(),
  id: z.string().uuid(),
});

export type PasswordCursor = z.infer<typeof passwordCursorSchema>;

export function encodePasswordCursor(payload: PasswordCursor): string {
  return Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
}

export function decodePasswordCursor(raw: string): PasswordCursor | null {
  try {
    const parsed = JSON.parse(Buffer.from(raw, 'base64url').toString('utf8'));
    const result = passwordCursorSchema.safeParse(parsed);
    return result.success ? result.data : null;
  } catch {
    return null;
  }
}

export const passwordEntryIdParamSchema = z.string().uuid();

export const cursorPayloadSchema = z.union([
  z.object({
    sort: z.literal('newest'),
    createdAt: z.string().datetime(),
    id: z.string().uuid(),
  }),
  z.object({
    sort: z.literal('largest'),
    fileSize: z.number().int().positive(),
    id: z.string().uuid(),
  }),
]);

export type MediaCursor = z.infer<typeof cursorPayloadSchema>;
export type MediaAction = z.infer<typeof mediaActionSchema>;

export function encodeCursor(payload: MediaCursor): string {
  return Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
}

export function decodeCursor(
  raw: string,
  expectedSort: 'newest' | 'largest'
): MediaCursor | null {
  try {
    const parsed = JSON.parse(Buffer.from(raw, 'base64url').toString('utf8'));
    const result = cursorPayloadSchema.safeParse(parsed);
    if (!result.success || result.data.sort !== expectedSort) return null;
    return result.data;
  } catch {
    return null;
  }
}
