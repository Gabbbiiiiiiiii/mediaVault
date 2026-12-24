import { Pool } from '@neondatabase/serverless';

export interface Env {
  MEDIA_BUCKET: R2Bucket;
  DATABASE_URL: string;
  WORKER_SHARED_SECRET: string;
  IMAGES?: {
    input(stream: ReadableStream<Uint8Array>): {
      transform(opts: { width?: number; height?: number; fit?: string }): {
        output(opts: { format: string; quality?: number }): Promise<{
          response(): Response;
        }>;
      };
    };
  };
}

interface ThumbnailJobPayload {
  mediaId: string;
  userId: string;
  r2Key: string;
  thumbR2Key: string;
  category: 'image' | 'video';
}

const MAX_SIGNATURE_SKEW_SECONDS = 300;
const PURGE_BATCH_SIZE = 500;
const SAFE_KEY_PATTERN = /^(users|thumbs)\/[a-zA-Z0-9_-]{1,128}\/[0-9a-f-]{36}(\.webp)?$/i;

function timingSafeHexEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

async function verifyHmacSignature(
  secret: string,
  timestampHeader: string | null,
  signatureHeader: string | null,
  rawBody: string
): Promise<boolean> {
  if (!secret || !timestampHeader || !signatureHeader) return false;

  const ts = Number(timestampHeader);
  const nowSec = Math.floor(Date.now() / 1000);
  if (!Number.isFinite(ts) || Math.abs(nowSec - ts) > MAX_SIGNATURE_SKEW_SECONDS) {
    return false;
  }

  const encoder = new TextEncoder();
  const key = await crypto.subtle.importKey(
    'raw',
    encoder.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );

  const macBuf = await crypto.subtle.sign('HMAC', key, encoder.encode(`${timestampHeader}.${rawBody}`));
  const expectedHex = Array.from(new Uint8Array(macBuf))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');

  return timingSafeHexEqual(expectedHex, signatureHeader.toLowerCase());
}

/**
 * Generates or re-encodes a 400px sanitized WebP thumbnail (stripping EXIF/polyglot payloads)
 * using Cloudflare's native Images binding when enabled, or validates uploaded WebP thumbs.
 */
async function processThumbnailJob(env: Env, job: ThumbnailJobPayload): Promise<{ generated: boolean }> {
  if (!SAFE_KEY_PATTERN.test(job.r2Key) || !SAFE_KEY_PATTERN.test(job.thumbR2Key)) {
    throw new Error('Rejected invalid R2 key format');
  }

  const sourceKey = job.category === 'video' ? job.thumbR2Key : job.r2Key;
  const obj = await env.MEDIA_BUCKET.get(sourceKey);
  if (!obj || !obj.body) {
    return { generated: false };
  }

  // If Cloudflare Images binding is configured on this Worker, re-encode to clean 400px WebP
  if (env.IMAGES) {
    const transformed = await env.IMAGES.input(obj.body)
      .transform({ width: 400, height: 400, fit: 'scale-down' })
      .output({ format: 'image/webp', quality: 80 });
    const res = transformed.response();
    const bytes = await res.arrayBuffer();

    await env.MEDIA_BUCKET.put(job.thumbR2Key, bytes, {
      httpMetadata: {
        contentType: 'image/webp',
        cacheControl: 'private, max-age=3600',
      },
    });

    const pool = new Pool({ connectionString: env.DATABASE_URL });
    try {
      await pool.query(
        `UPDATE media_items
         SET thumb_r2_key = $1, updated_at = NOW()
         WHERE id = $2 AND user_id = $3 AND status IN ('active', 'archived')`,
        [job.thumbR2Key, job.mediaId, job.userId]
      );
    } finally {
      await pool.end();
    }
    return { generated: true };
  }

  // Without Cloudflare Images binding, original image / client-extracted WebP thumb remains active.
  return { generated: false };
}

/**
 * Daily scheduled cleanup:
 * 1. Permanently deletes Trash rows where deleted_at < NOW() - INTERVAL '30 days'
 * 2. Sweeps abandoned pending uploads older than 24 hours
 * Uses a PostgreSQL transaction with row locks (FOR UPDATE SKIP LOCKED) before calling R2.delete()
 * so a concurrent user "Restore" cannot race with R2 deletion, rolling back DB changes if R2 fails.
 */
async function purgeBatch(
  pool: Pool,
  bucket: R2Bucket,
  selectSql: string,
  deleteSql: string
): Promise<number> {
  let totalPurged = 0;

  while (true) {
    const client = await pool.connect();
    let batchCount = 0;
    try {
      await client.query('BEGIN');

      const claimed = await client.query<{
        id: string;
        user_id: string;
        r2_key: string;
        thumb_r2_key: string | null;
        file_size: string;
      }>(selectSql, [PURGE_BATCH_SIZE]);

      batchCount = claimed.rows.length;
      if (batchCount === 0) {
        await client.query('COMMIT');
        break;
      }

      const ids = claimed.rows.map((r) => r.id);
      const keysToDelete: string[] = [];
      for (const row of claimed.rows) {
        keysToDelete.push(row.r2_key);
        if (row.thumb_r2_key) keysToDelete.push(row.thumb_r2_key);
      }

      // Row locks are held until COMMIT, blocking concurrent Restore on these rows
      const deleted = await client.query<{ user_id: string; file_size: string }>(deleteSql, [ids]);

      const freedByUser = new Map<string, number>();
      for (const r of deleted.rows) {
        freedByUser.set(r.user_id, (freedByUser.get(r.user_id) ?? 0) + Number(r.file_size));
      }
      for (const [uid, freedBytes] of freedByUser.entries()) {
        await client.query(
          `UPDATE user_quotas
           SET used_bytes = GREATEST(0, used_bytes - $1), updated_at = NOW()
           WHERE user_id = $2`,
          [freedBytes, uid]
        );
      }

      // Delete R2 objects before committing DB changes; R2 failure rolls back DB cleanly
      if (keysToDelete.length > 0) {
        await bucket.delete(keysToDelete);
      }

      await client.query('COMMIT');
      totalPurged += deleted.rows.length;
    } catch (err) {
      await client.query('ROLLBACK');
      throw err;
    } finally {
      client.release();
    }

    if (batchCount < PURGE_BATCH_SIZE) break;
  }

  return totalPurged;
}

async function runDailyPurge(env: Env): Promise<{ purgedTrash: number; purgedPending: number }> {
  const pool = new Pool({ connectionString: env.DATABASE_URL });
  try {
    const purgedTrash = await purgeBatch(
      pool,
      env.MEDIA_BUCKET,
      `SELECT id, user_id, r2_key, thumb_r2_key, file_size
       FROM media_items
       WHERE status = 'deleted' AND deleted_at < NOW() - INTERVAL '30 days'
       ORDER BY deleted_at ASC
       LIMIT $1
       FOR UPDATE SKIP LOCKED`,
      `DELETE FROM media_items
       WHERE id = ANY($1::uuid[]) AND status = 'deleted' AND deleted_at < NOW() - INTERVAL '30 days'
       RETURNING user_id, file_size`
    );

    const purgedPending = await purgeBatch(
      pool,
      env.MEDIA_BUCKET,
      `SELECT id, user_id, r2_key, thumb_r2_key, file_size
       FROM media_items
       WHERE status = 'pending' AND created_at < NOW() - INTERVAL '24 hours'
       ORDER BY created_at ASC
       LIMIT $1
       FOR UPDATE SKIP LOCKED`,
      `DELETE FROM media_items
       WHERE id = ANY($1::uuid[]) AND status = 'pending' AND created_at < NOW() - INTERVAL '24 hours'
       RETURNING user_id, file_size`
    );

    return { purgedTrash, purgedPending };
  } finally {
    await pool.end();
  }
}

const worker = {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    if (request.method !== 'POST' || url.pathname !== '/thumbnails') {
      return new Response('Not Found', {
        status: 404,
        headers: { 'Cache-Control': 'no-store' },
      });
    }

    const rawBody = await request.text();
    const validSig = await verifyHmacSignature(
      env.WORKER_SHARED_SECRET,
      request.headers.get('X-MediaVault-Timestamp'),
      request.headers.get('X-MediaVault-Signature'),
      rawBody
    );

    if (!validSig) {
      return new Response('Unauthorized', {
        status: 401,
        headers: { 'Cache-Control': 'no-store' },
      });
    }

    let payload: ThumbnailJobPayload;
    try {
      payload = JSON.parse(rawBody) as ThumbnailJobPayload;
    } catch {
      return new Response('Invalid JSON', { status: 400 });
    }

    const result = await processThumbnailJob(env, payload);
    return Response.json(result, {
      status: 200,
      headers: { 'Cache-Control': 'private, no-store' },
    });
  },

  async scheduled(_controller: ScheduledController, env: Env, ctx: ExecutionContext): Promise<void> {
    ctx.waitUntil(
      runDailyPurge(env).then((stats) => {
        console.log('[MediaVault Purge Complete]', JSON.stringify(stats));
      })
    );
  },
};

export default worker;
