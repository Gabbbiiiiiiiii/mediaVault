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
