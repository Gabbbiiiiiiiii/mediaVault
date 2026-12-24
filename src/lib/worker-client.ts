import crypto from 'node:crypto';

/**
 * Triggers the Cloudflare Worker thumbnail pipeline via an HMAC-SHA256 signed POST.
 * Best-effort async trigger — upload activation succeeds even if worker URL is unconfigured.
 */
export async function triggerThumbnailJob(payload: {
  mediaId: string;
  userId: string;
  r2Key: string;
  thumbR2Key: string;
  category: 'image' | 'video';
}): Promise<void> {
  const workerUrl = process.env.MEDIA_WORKER_URL;
  const secret = process.env.WORKER_SHARED_SECRET;
  if (!workerUrl || !secret) return;

  // Validate worker URL strictly against HTTPS (or localhost in dev)
  let targetUrl: URL;
  try {
    targetUrl = new URL('/thumbnails', workerUrl);
    const isLocalDev =
      process.env.NODE_ENV !== 'production' &&
      (targetUrl.hostname === 'localhost' || targetUrl.hostname === '127.0.0.1');
    if (targetUrl.protocol !== 'https:' && !isLocalDev) {
      return;
    }
  } catch {
    return;
  }

  const body = JSON.stringify(payload);
  const timestamp = String(Math.floor(Date.now() / 1000));
  const signature = crypto
    .createHmac('sha256', secret)
    .update(`${timestamp}.${body}`)
    .digest('hex');

  try {
    await fetch(targetUrl.toString(), {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-MediaVault-Timestamp': timestamp,
        'X-MediaVault-Signature': signature,
      },
      body,
      redirect: 'error',
      signal: AbortSignal.timeout(5000),
    });
  } catch {
    // Non-blocking: original media remains active and thumbnails can be retried
  }
}
