/// <reference lib="webworker" />

const CACHE_VERSION = 'v2';
const SHELL_CACHE = `mediavault-shell-${CACHE_VERSION}`;
const STATIC_CACHE = `mediavault-static-${CACHE_VERSION}`;
const ASSET_CACHE = `mediavault-asset-${CACHE_VERSION}`;
const ACTIVE_CACHES = new Set([SHELL_CACHE, STATIC_CACHE, ASSET_CACHE]);

const PRECACHE_ASSETS = [
  '/manifest.webmanifest',
  '/icons/icon-192.png',
  '/icons/icon-512.png',
  '/icons/apple-touch-icon.png',
  '/images/vault-cover.jpg',
];

function isCacheableBasicResponse(res) {
  return Boolean(res && res.ok && res.status === 200 && res.type === 'basic' && !res.redirected);
}

function isAdminReferrer(request) {
  if (!request.referrer) return false;
  try {
    const refUrl = new URL(request.referrer);
    return (
      refUrl.origin === self.location.origin &&
      (refUrl.pathname === '/admin' || refUrl.pathname.startsWith('/admin/'))
    );
  } catch {
    return false;
  }
}

async function isAdminClient(clientId) {
  if (!clientId) return false;
  try {
    const client = await self.clients.get(clientId);
    if (!client || !client.url) return false;
    const u = new URL(client.url);
    return (
      u.origin === self.location.origin &&
      (u.pathname === '/admin' || u.pathname.startsWith('/admin/'))
    );
  } catch {
    return false;
  }
}

function shouldBypass(request, url) {
  if (request.method !== 'GET') return true;
  if (url.origin !== self.location.origin) return true;
  if (request.headers.has('authorization')) return true;

  const p = url.pathname;
  if (
    p === '/sw.js' ||
    p === '/api' ||
    p.startsWith('/api/') ||
    p === '/admin' ||
    p.startsWith('/admin/') ||
    p.startsWith('/__/auth/')
  ) {
    return true;
  }

  if (isAdminReferrer(request)) return true;

  return false;
}

async function fetchWithTimeout(request, timeoutMs) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(request, { signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Caches same-origin `/_next/static/*` JS/CSS chunks into STATIC_CACHE so even a
 * brand-new first visit (loaded before SW took control) works 100% offline immediately.
 */
async function warmStaticUrls(rawUrls) {
  if (!Array.isArray(rawUrls) || rawUrls.length === 0) return;
  const staticCache = await caches.open(STATIC_CACHE);
  const uniquePaths = new Set();

  for (const raw of rawUrls) {
    if (typeof raw !== 'string') continue;
    try {
      const parsed = new URL(raw, self.location.origin);
      if (parsed.origin !== self.location.origin) continue;
      if (!parsed.pathname.startsWith('/_next/static/')) continue;
      uniquePaths.add(parsed.href);
    } catch {
      // Ignore malformed URLs
    }
  }

  await Promise.allSettled(
    Array.from(uniquePaths).map(async (href) => {
      try {
        const req = new Request(href, { credentials: 'same-origin' });
        const existing = await staticCache.match(req);
        if (existing) return;
        const res = await fetch(req);
        if (isCacheableBasicResponse(res)) {
          await staticCache.put(req, res);
        }
      } catch {
        // Non-fatal
      }
    })
  );
}

async function warmRootShell() {
  try {
    const cache = await caches.open(SHELL_CACHE);
    const res = await fetch(new Request('/', { cache: 'no-cache' }));
    if (isCacheableBasicResponse(res)) {
      const htmlCopy = res.clone();
      await cache.put('/', res.clone());
      // Extract and precache every /_next/static/* JS/CSS asset referenced by the root HTML shell
      try {
        const html = await htmlCopy.text();
        const matches = html.match(/\/_next\/static\/[^"'\s<>)]+/g);
        if (matches && matches.length > 0) {
          await warmStaticUrls(matches);
        }
      } catch {
        // Non-fatal
      }
    }
  } catch {
    // Offline or transient failure during warm-up is non-fatal
  }
}

self.addEventListener('install', (event) => {
  const isFirstInstall = !self.registration.active;
  event.waitUntil(
    (async () => {
      const assetCache = await caches.open(ASSET_CACHE);
      await Promise.allSettled(
        PRECACHE_ASSETS.map(async (assetUrl) => {
          try {
            const res = await fetch(new Request(assetUrl, { cache: 'reload' }));
            if (isCacheableBasicResponse(res)) {
              await assetCache.put(assetUrl, res);
            }
          } catch {
            // Non-fatal: individual optional asset failure should not block SW install
          }
        })
      );
      await warmRootShell();
      // Activate immediately only on initial install so first session gets offline support;
      // on upgrades, wait for the user's Reload confirmation so active tabs don't hit chunk mismatches.
      if (isFirstInstall) {
        await self.skipWaiting();
      }
    })()
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    (async () => {
      const keys = await caches.keys();
      await Promise.all(
        keys
          .filter((key) => key.startsWith('mediavault-') && !ACTIVE_CACHES.has(key))
          .map((key) => caches.delete(key))
      );
      await self.clients.claim();
    })()
  );
});

self.addEventListener('message', (event) => {
  const data = event.data;
  if (!data || typeof data !== 'object') return;

  if (data.type === 'SKIP_WAITING') {
    void self.skipWaiting();
  } else if (data.type === 'WARM_SHELL') {
    event.waitUntil(
      (async () => {
        const senderId = event.source && 'id' in event.source ? event.source.id : '';
        if (await isAdminClient(senderId)) return;
        await warmRootShell();
      })()
    );
  } else if (data.type === 'WARM_ASSETS' && Array.isArray(data.urls)) {
    event.waitUntil(
      (async () => {
        const senderId = event.source && 'id' in event.source ? event.source.id : '';
        if (await isAdminClient(senderId)) return;
        await warmStaticUrls(data.urls);
      })()
    );
  }
});

self.addEventListener('sync', (event) => {
  if (event.tag !== 'mediavault-sync') return;
  event.waitUntil(
    (async () => {
      const windowClients = await self.clients.matchAll({
        type: 'window',
        includeUncontrolled: false,
      });
      for (const client of windowClients) {
        client.postMessage({ type: 'SYNC_NOW' });
      }
    })()
  );
});

self.addEventListener('fetch', (event) => {
  const request = event.request;
  let url;
  try {
    url = new URL(request.url);
  } catch {
    return;
  }

  if (shouldBypass(request, url)) {
    return;
  }

  // 1. Root App Shell navigations (/ and /?source=pwa, /?section=passwords, etc.)
  // Network-First with canonical '/' cache key so query params never fragment or leak in CacheStorage.
  if (request.mode === 'navigate') {
    if (url.pathname !== '/') return;
    event.respondWith(
      (async () => {
        const cache = await caches.open(SHELL_CACHE);
        try {
          const networkRes = await fetchWithTimeout(request, 8000);
          if (isCacheableBasicResponse(networkRes)) {
            await cache.put('/', networkRes.clone());
          }
          return networkRes;
        } catch {
          const cached = await cache.match('/');
          if (cached) return cached;
          return new Response(
            '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>MediaVault Offline</title><style>body{margin:0;min-height:100vh;display:grid;place-items:center;background:#06080f;color:#e2e8f0;font-family:system-ui,sans-serif;padding:24px;text-align:center}main{max-width:400px;background:#0f172a;border:1px solid #1e293b;border-radius:20px;padding:28px}h1{margin:0 0 8px;font-size:18px}p{margin:0;font-size:13px;color:#94a3b8;line-height:1.5}</style></head><body><main><h1>MediaVault is offline</h1><p>Open MediaVault once while connected to finish caching the app shell for offline use.</p></main></body></html>',
            {
              status: 503,
              headers: {
                'Content-Type': 'text/html; charset=utf-8',
                'Cache-Control': 'no-store',
              },
            }
          );
        }
      })()
    );
    return;
  }

  // 2. Content-hashed immutable Next.js static chunks (/_next/static/*) -> Cache-First
  if (url.pathname.startsWith('/_next/static/')) {
    event.respondWith(
      (async () => {
        if (await isAdminClient(event.clientId)) {
          return fetch(request);
        }
        const cache = await caches.open(STATIC_CACHE);
        const cached = await cache.match(request);
        if (cached) return cached;
        try {
          const networkRes = await fetch(request);
          if (isCacheableBasicResponse(networkRes)) {
            await cache.put(request, networkRes.clone());
          }
          return networkRes;
        } catch {
          return new Response('', { status: 503, statusText: 'Offline' });
        }
      })()
    );
    return;
  }

  // 3. Static PWA icons, manifest, and self-hosted cover image -> Stale-While-Revalidate
  const isStaticBrandAsset =
    url.pathname === '/manifest.webmanifest' ||
    url.pathname === '/icon.svg' ||
    url.pathname === '/images/vault-cover.jpg' ||
    url.pathname.startsWith('/icons/') ||
    (url.pathname === '/_next/image' && url.searchParams.get('url') === '/images/vault-cover.jpg');

  if (isStaticBrandAsset) {
    event.respondWith(
      (async () => {
        if (await isAdminClient(event.clientId)) {
          return fetch(request);
        }
        const cache = await caches.open(ASSET_CACHE);
        const cached = await cache.match(request);
        const revalidatePromise = fetch(request)
          .then(async (networkRes) => {
            if (isCacheableBasicResponse(networkRes)) {
              await cache.put(request, networkRes.clone());
            }
            return networkRes;
          })
          .catch(() => null);

        if (cached) {
          event.waitUntil(revalidatePromise);
          return cached;
        }
        const fresh = await revalidatePromise;
        return fresh ?? new Response('', { status: 504 });
      })()
    );
  }
});
