'use client';

import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type { User } from 'firebase/auth';
import {
  AlertTriangle,
  Archive,
  CheckCircle2,
  CheckSquare,
  CloudOff,
  FileText,
  Film,
  FolderOpen,
  HardDrive,
  Image as ImageIcon,
  KeyRound,
  LogOut,
  Play,
  RefreshCw,
  RotateCcw,
  Smartphone,
  Square,
  Trash2,
  WifiOff,
} from 'lucide-react';
import { BrandLogo } from './BrandLogo';
import { OfflineStatusBar } from './OfflineStatusBar';
import { usePwa } from './PwaProvider';
import {
  fetchQuotaSummary,
  invalidateMediaUrlCache,
  isLikelyNetworkError,
  listMedia,
  mutateMediaBatch,
  mutateMediaItem,
  prefetchMediaAccessUrl,
} from '@/lib/api-client';
import { formatBytes, formatDuration } from '@/lib/client-media';
import type { PublicMediaItem } from '@/lib/media-handlers';
import type { QuotaSummary } from '@/lib/media-repo';
import {
  clearOfflineMediaCacheForUser,
  getOfflineStorageStats,
  type OfflineQueuedUploadRecord,
  type OfflineStorageStats,
} from '@/lib/offline-db';
import {
  cacheMediaItems,
  cacheQuotaSummary,
  cacheThumbnailsForItems,
  getAllCachedThumbnailsMap,
  listQueuedMediaUploads,
  listSavedMediaIds,
  pruneDeletedMediaOffline,
  readCachedQuotaSummary,
  readOfflineMediaView,
  removeQueuedMediaUpload,
} from '@/lib/offline-media';
import {
  classifyAuthFailure,
  signOutAndWipeAll,
  subscribeOfflineBroadcast,
} from '@/lib/offline-session';
import {
  getSyncStatusSnapshot,
  refreshPendingSyncCounts,
  runUnifiedOfflineSync,
  subscribeMediaSynced,
  subscribeSyncStatus,
  type SyncStatusSnapshot,
} from '@/lib/offline-sync';
import { useBlobObjectUrl } from '@/lib/use-blob-url';
import type { MediaAction } from '@/lib/validation';
import { MediaPreviewModal } from './MediaPreviewModal';
import { PasswordVault } from './PasswordVault';
import { SectionErrorBoundary } from './SectionErrorBoundary';
import { UploadDropzone } from './UploadDropzone';

type VaultView = 'active' | 'archived' | 'deleted';
type VaultSection = 'media' | 'passwords';
type CategoryFilter = 'all' | 'image' | 'video' | 'file';

interface CachedMediaPage {
  items: PublicMediaItem[];
  nextCursor: string | null;
  fetchedAt: number;
}

const INITIAL_PAGE_SIZE = 24;
const NEXT_PAGE_SIZE = 36;
const VIEW_CACHE_MAX_AGE_MS = 420_000;
const HOVER_PREFETCH_DELAY_MS = 120;

function OfflineAwareThumb({
  remoteUrl,
  cachedBlob,
  alt,
  category,
  eager,
}: {
  remoteUrl?: string | null;
  cachedBlob?: Blob | null;
  alt: string;
  category: PublicMediaItem['category'];
  eager: boolean;
}) {
  const blobUrl = useBlobObjectUrl(cachedBlob);
  const src = remoteUrl || blobUrl;

  if (src) {
    return (
      /* eslint-disable-next-line @next/next/no-img-element */
      <img
        src={src}
        alt={alt}
        loading={eager ? 'eager' : 'lazy'}
        fetchPriority={eager ? 'high' : 'auto'}
        decoding="async"
        referrerPolicy="no-referrer"
        className="h-full w-full object-cover transition duration-300 group-hover:scale-105"
      />
    );
  }

  return (
    <div className="flex h-full w-full flex-col items-center justify-center gap-2 text-slate-500">
      {category === 'video' ? (
        <Film className="h-9 w-9 text-indigo-400/70" />
      ) : category === 'image' ? (
        <ImageIcon className="h-9 w-9 text-indigo-400/70" />
      ) : (
        <FileText className="h-9 w-9 text-slate-400/70" />
      )}
      <span className="px-3 text-[11px] uppercase tracking-wide text-slate-500">{category}</span>
    </div>
  );
}

export interface VaultDashboardProps {
  user: User;
  isOfflineSession?: boolean;
  onOnlineVerified?: () => void;
}

export function VaultDashboard({
  user,
  isOfflineSession = false,
  onOnlineVerified,
}: VaultDashboardProps) {
  const { isOnline, isInstalled, openInstallModal, warmLoadedAssets } = usePwa();

  const [section, setSection] = useState<VaultSection>(() => {
    if (typeof window !== 'undefined') {
      const qs = new URLSearchParams(window.location.search);
      if (qs.get('section') === 'passwords') return 'passwords';
    }
    return 'media';
  });
  const [view, setView] = useState<VaultView>('active');
  const [category, setCategory] = useState<CategoryFilter>('all');
  const [sort, setSort] = useState<'newest' | 'largest'>('newest');
  const [items, setItems] = useState<PublicMediaItem[]>([]);
  const [nextCursor, setNextCursor] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadingMore, setLoadingMore] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [quota, setQuota] = useState<QuotaSummary | null>(null);
  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set());
  const [previewItem, setPreviewItem] = useState<PublicMediaItem | null>(null);
  const [previewQueuedItem, setPreviewQueuedItem] = useState<OfflineQueuedUploadRecord | null>(null);

  // Offline state
  const [queuedUploads, setQueuedUploads] = useState<OfflineQueuedUploadRecord[]>([]);
  const [savedMediaIds, setSavedMediaIds] = useState<Set<string>>(new Set());
  const [cachedThumbs, setCachedThumbs] = useState<Map<string, Blob>>(new Map());
  const [offlineStats, setOfflineStats] = useState<OfflineStorageStats | null>(null);
  const [syncStatus, setSyncStatus] = useState<SyncStatusSnapshot>(() => getSyncStatusSnapshot());
  const [clearingCache, setClearingCache] = useState(false);

  const sentinelRef = useRef<HTMLDivElement | null>(null);
  const mainRef = useRef<HTMLElement | null>(null);
  const viewCacheRef = useRef<Map<string, CachedMediaPage>>(new Map());
  const hoverTimerRef = useRef<number | null>(null);

  const effectivelyOnline = isOnline && !isOfflineSession;
  const currentCacheKey = `${user.uid}:${view}:${category}:${sort}`;

  const refreshLocalOfflineState = useCallback(async () => {
    const [queued, saved, thumbs, stats] = await Promise.all([
      listQueuedMediaUploads(user.uid),
      listSavedMediaIds(user.uid),
      getAllCachedThumbnailsMap(user.uid),
      getOfflineStorageStats(user.uid),
    ]);
    setQueuedUploads(queued);
    setSavedMediaIds(saved);
    setCachedThumbs(thumbs);
    setOfflineStats(stats);
    await refreshPendingSyncCounts(user.uid);
  }, [user.uid]);

  // Cache all loaded /_next/static/* chunks (including VaultDashboard + PasswordVault) into the SW
  // immediately after verified standard-user mount so even a first-visit offline reload works seamlessly.
  useEffect(() => {
    if (!isOnline) return;
    warmLoadedAssets();
    const timer = window.setTimeout(() => {
      warmLoadedAssets();
    }, 1_000);
    return () => window.clearTimeout(timer);
  }, [isOnline, warmLoadedAssets]);

  // Initial local offline state & cross-tab subscriptions
  useEffect(() => {
    let cancelled = false;
    void Promise.resolve().then(() => {
      if (!cancelled) void refreshLocalOfflineState();
    });
    const unsubSync = subscribeSyncStatus(setSyncStatus);
    const unsubBroadcast = subscribeOfflineBroadcast((msg) => {
      if (msg.type === 'LOCK_AND_WIPE') {
        viewCacheRef.current.clear();
        setItems([]);
        setQueuedUploads([]);
        setCachedThumbs(new Map());
        setSavedMediaIds(new Set());
        setPreviewItem(null);
        setPreviewQueuedItem(null);
        return;
      }
      if (
        (msg.type === 'MEDIA_OFFLINE_UPDATED' || msg.type === 'PASSWORD_OFFLINE_UPDATED') &&
        msg.userId === user.uid
      ) {
        void refreshLocalOfflineState();
      }
    });

    const onSwMessage = (ev: MessageEvent) => {
      if (ev.data?.type === 'SYNC_NOW' && navigator.onLine) {
        void runUnifiedOfflineSync(user);
      }
    };
    if (typeof navigator !== 'undefined' && 'serviceWorker' in navigator) {
      navigator.serviceWorker.addEventListener('message', onSwMessage);
    }

    return () => {
      cancelled = true;
      unsubSync();
      unsubBroadcast();
      if (typeof navigator !== 'undefined' && 'serviceWorker' in navigator) {
        navigator.serviceWorker.removeEventListener('message', onSwMessage);
      }
    };
  }, [user, refreshLocalOfflineState]);

  const loadQuota = useCallback(async () => {
    if (!effectivelyOnline) {
      const cached = await readCachedQuotaSummary(user.uid);
      if (cached) setQuota(cached);
      return;
    }
    try {
      const q = await fetchQuotaSummary(user);
      setQuota(q);
      void cacheQuotaSummary(user.uid, q);
    } catch (err) {
      if (classifyAuthFailure(err) === 'hard_auth_rejected') {
        await signOutAndWipeAll('Your session expired or was revoked.');
        return;
      }
      const cached = await readCachedQuotaSummary(user.uid);
      if (cached) setQuota(cached);
    }
  }, [user, effectivelyOnline]);

  const loadPage = useCallback(
    async (cursorToLoad: string | null, append: boolean, silent = false) => {
      if (append) setLoadingMore(true);
      else if (!silent) setLoading(true);
      setError(null);

      if (!effectivelyOnline) {
        try {
          const offlineItems = await readOfflineMediaView(user.uid, {
            status: view,
            category: category === 'all' ? undefined : category,
            sort,
          });
          setItems(offlineItems);
          setNextCursor(null);
          const cachedQ = await readCachedQuotaSummary(user.uid);
          if (cachedQ) setQuota(cachedQ);
        } finally {
          setLoading(false);
          setLoadingMore(false);
        }
        return;
      }

      try {
        const res = await listMedia(user, {
          status: view,
          category: category === 'all' ? undefined : category,
          sort,
          cursor: cursorToLoad,
          limit: append ? NEXT_PAGE_SIZE : INITIAL_PAGE_SIZE,
        });
        setItems((prev) => {
          const nextItems = append ? [...prev, ...res.items] : res.items;
          if (!append) {
            viewCacheRef.current.set(currentCacheKey, {
              items: nextItems,
              nextCursor: res.nextCursor,
              fetchedAt: Date.now(),
            });
          }
          return nextItems;
        });
        setNextCursor(res.nextCursor);
        void cacheMediaItems(user.uid, res.items, {
          status: view,
          category: category === 'all' ? undefined : category,
          isFirstPage: !append,
        });
        void cacheThumbnailsForItems(user.uid, res.items).then(() => {
          void getAllCachedThumbnailsMap(user.uid).then(setCachedThumbs);
        });
      } catch (err) {
        if (classifyAuthFailure(err) === 'hard_auth_rejected') {
          await signOutAndWipeAll('Your session expired or was revoked.');
          return;
        }
        if (isLikelyNetworkError(err)) {
          const offlineItems = await readOfflineMediaView(user.uid, {
            status: view,
            category: category === 'all' ? undefined : category,
            sort,
          });
          setItems(offlineItems);
          setNextCursor(null);
          setError(null);
        } else {
          setError(err instanceof Error ? err.message : 'Failed to load vault items');
        }
      } finally {
        setLoading(false);
        setLoadingMore(false);
      }
    },
    [user, view, category, sort, currentCacheKey, effectivelyOnline]
  );

  // Immediately insert each completed upload (direct OR offline-synced) into the live grid
  const handleItemUploaded = useCallback(
    (uploaded: PublicMediaItem) => {
      viewCacheRef.current.clear();

      setQuota((prev) => {
        if (!prev) return prev;
        const next: QuotaSummary = {
          ...prev,
          usedBytes: prev.usedBytes + uploaded.fileSize,
          countsByStatus: {
            ...prev.countsByStatus,
            active: prev.countsByStatus.active + 1,
          },
          countsByCategory: {
            ...prev.countsByCategory,
            [uploaded.category]: prev.countsByCategory[uploaded.category] + 1,
          },
        };
        void cacheQuotaSummary(user.uid, next);
        return next;
      });

      const matchesCurrentView =
        view === 'active' && (category === 'all' || category === uploaded.category);
      if (!matchesCurrentView) return;

      setItems((prev) => {
        if (prev.some((it) => it.id === uploaded.id)) return prev;
        const next =
          sort === 'largest'
            ? [...prev, uploaded].sort((a, b) => b.fileSize - a.fileSize)
            : [uploaded, ...prev];
        viewCacheRef.current.set(currentCacheKey, {
          items: next,
          nextCursor,
          fetchedAt: Date.now(),
        });
        return next;
      });
    },
    [user.uid, view, category, sort, currentCacheKey, nextCursor]
  );

  useEffect(() => {
    return subscribeMediaSynced((syncedItem) => {
      handleItemUploaded(syncedItem);
      void refreshLocalOfflineState();
    });
  }, [handleItemUploaded, refreshLocalOfflineState]);

  const triggerSync = useCallback(
    async (includeFailedRecoverable = false) => {
      if (!navigator.onLine) return;
      const res = await runUnifiedOfflineSync(user, { includeFailedRecoverable });
      if (res.verified) {
        onOnlineVerified?.();
        if (res.syncedMedia > 0 || isOfflineSession) {
          viewCacheRef.current.clear();
          await Promise.all([loadPage(null, false, true), loadQuota()]);
        }
      }
      await refreshLocalOfflineState();
    },
    [user, onOnlineVerified, isOfflineSession, loadPage, loadQuota, refreshLocalOfflineState]
  );

  // Auto-sync when connectivity returns or tab becomes visible
  useEffect(() => {
    if (!isOnline) return;
    const hasPending =
      isOfflineSession ||
      syncStatus.pendingMediaCount > 0 ||
      syncStatus.pendingPasswordCount > 0;
    if (!hasPending) return;

    let cancelled = false;
    void Promise.resolve().then(() => {
      if (!cancelled) void triggerSync(false);
    });
    return () => {
      cancelled = true;
    };
  }, [
    isOnline,
    isOfflineSession,
    syncStatus.pendingMediaCount,
    syncStatus.pendingPasswordCount,
    triggerSync,
  ]);

  useEffect(() => {
    const onVisible = () => {
      if (document.visibilityState === 'visible' && navigator.onLine) {
        const snap = getSyncStatusSnapshot();
        if (
          isOfflineSession ||
          snap.pendingMediaCount > 0 ||
          snap.pendingPasswordCount > 0
        ) {
          void triggerSync(false);
        }
      }
    };
    document.addEventListener('visibilitychange', onVisible);
    return () => document.removeEventListener('visibilitychange', onVisible);
  }, [isOfflineSession, triggerSync]);

  // Captive portal recovery: gentle check while browser reports online yet session is still offline
  useEffect(() => {
    if (!isOfflineSession || !isOnline) return;
    const id = window.setInterval(() => {
      if (document.visibilityState === 'visible' && navigator.onLine) {
        void triggerSync(false);
      }
    }, 30_000);
    return () => window.clearInterval(id);
  }, [isOfflineSession, isOnline, triggerSync]);

  const applyCachedViewOrLoading = useCallback((nextKey: string) => {
    const cached = viewCacheRef.current.get(nextKey);
    if (cached && Date.now() - cached.fetchedAt < VIEW_CACHE_MAX_AGE_MS) {
      setItems(cached.items);
      setNextCursor(cached.nextCursor);
      setLoading(false);
    } else {
      setLoading(true);
    }
  }, []);

  useEffect(() => {
    let cancelled = false;
    const cached = viewCacheRef.current.get(currentCacheKey);
    const hasFreshCache = Boolean(cached && Date.now() - cached.fetchedAt < VIEW_CACHE_MAX_AGE_MS);

    if (!effectivelyOnline) {
      Promise.all([
        readOfflineMediaView(user.uid, {
          status: view,
          category: category === 'all' ? undefined : category,
          sort,
        }),
        readCachedQuotaSummary(user.uid),
      ])
        .then(([offlineItems, cachedQ]) => {
          if (cancelled) return;
          setItems(offlineItems);
          setNextCursor(null);
          if (cachedQ) setQuota(cachedQ);
          setError(null);
        })
        .finally(() => {
          if (!cancelled) setLoading(false);
        });
      return () => {
        cancelled = true;
      };
    }

    Promise.all([
      listMedia(user, {
        status: view,
        category: category === 'all' ? undefined : category,
        sort,
        cursor: null,
        limit: INITIAL_PAGE_SIZE,
      }),
      fetchQuotaSummary(user).catch(() => null),
    ])
      .then(([pageRes, quotaRes]) => {
        if (cancelled) return;
        viewCacheRef.current.set(currentCacheKey, {
          items: pageRes.items,
          nextCursor: pageRes.nextCursor,
          fetchedAt: Date.now(),
        });
        setItems(pageRes.items);
        setNextCursor(pageRes.nextCursor);
        if (quotaRes) {
          setQuota(quotaRes);
          void cacheQuotaSummary(user.uid, quotaRes);
        }
        setError(null);
        void cacheMediaItems(user.uid, pageRes.items, {
          status: view,
          category: category === 'all' ? undefined : category,
          isFirstPage: true,
        });
        void cacheThumbnailsForItems(user.uid, pageRes.items).then(() => {
          if (!cancelled) {
            void getAllCachedThumbnailsMap(user.uid).then((m) => {
              if (!cancelled) setCachedThumbs(m);
            });
          }
        });
      })
      .catch(async (err) => {
        if (cancelled) return;
        if (classifyAuthFailure(err) === 'hard_auth_rejected') {
          await signOutAndWipeAll('Your session expired or was revoked.');
          return;
        }
        if (isLikelyNetworkError(err)) {
          const [offlineItems, cachedQ] = await Promise.all([
            readOfflineMediaView(user.uid, {
              status: view,
              category: category === 'all' ? undefined : category,
              sort,
            }),
            readCachedQuotaSummary(user.uid),
          ]);
          if (cancelled) return;
          setItems(offlineItems);
          setNextCursor(null);
          if (cachedQ) setQuota(cachedQ);
          setError(null);
          return;
        }
        if (!hasFreshCache) {
          setError(err instanceof Error ? err.message : 'Failed to load vault items');
        }
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });

    return () => {
      cancelled = true;
    };
  }, [user, view, category, sort, currentCacheKey, effectivelyOnline]);

  useEffect(() => {
    return () => {
      if (hoverTimerRef.current !== null) {
        window.clearTimeout(hoverTimerRef.current);
        hoverTimerRef.current = null;
      }
    };
  }, []);

  useEffect(() => {
    const el = sentinelRef.current;
    if (!el || !nextCursor || loading || loadingMore || !effectivelyOnline) return;

    const observer = new IntersectionObserver(
      (entries) => {
        if (entries[0]?.isIntersecting && nextCursor && !loadingMore) {
          void loadPage(nextCursor, true);
        }
      },
      { rootMargin: '500px' }
    );
    observer.observe(el);
    return () => observer.disconnect();
  }, [nextCursor, loading, loadingMore, loadPage, effectivelyOnline]);

  const schedulePrefetch = useCallback(
    (item: PublicMediaItem) => {
      if (!effectivelyOnline) return;
      if (hoverTimerRef.current !== null) {
        window.clearTimeout(hoverTimerRef.current);
      }
      hoverTimerRef.current = window.setTimeout(() => {
        hoverTimerRef.current = null;
        prefetchMediaAccessUrl(user, item);
      }, HOVER_PREFETCH_DELAY_MS);
    },
    [user, effectivelyOnline]
  );

  const cancelScheduledPrefetch = useCallback(() => {
    if (hoverTimerRef.current !== null) {
      window.clearTimeout(hoverTimerRef.current);
      hoverTimerRef.current = null;
    }
  }, []);

  async function refreshAll(silent = false) {
    setSelectedIds(new Set());
    viewCacheRef.current.clear();
    await Promise.all([loadPage(null, false, silent), loadQuota(), refreshLocalOfflineState()]);
  }

  async function handleSingleAction(id: string, action: MediaAction) {
    if (!effectivelyOnline) return;
    try {
      await mutateMediaItem(user, id, action);
    } catch (err) {
      if (classifyAuthFailure(err) === 'hard_auth_rejected') {
        await signOutAndWipeAll('Your session expired or was revoked.');
        return;
      }
      throw err;
    }
    if (action === 'permanent_delete') {
      invalidateMediaUrlCache(id);
      await pruneDeletedMediaOffline(user.uid, [id]);
    }
    await refreshAll(true);
  }

  async function handleBatchAction(action: MediaAction) {
    if (!effectivelyOnline) return;
    const ids = Array.from(selectedIds);
    if (ids.length === 0) return;
    try {
      await mutateMediaBatch(user, ids, action);
    } catch (err) {
      if (classifyAuthFailure(err) === 'hard_auth_rejected') {
        await signOutAndWipeAll('Your session expired or was revoked.');
        return;
      }
      throw err;
    }
    if (action === 'permanent_delete') {
      for (const id of ids) invalidateMediaUrlCache(id);
      await pruneDeletedMediaOffline(user.uid, ids);
    }
    await refreshAll(true);
  }

  async function handleRemoveQueuedUpload(localId: string) {
    await removeQueuedMediaUpload(user, localId, true);
    await refreshLocalOfflineState();
  }

  async function handleClearOfflineCache() {
    if (clearingCache) return;
    setClearingCache(true);
    try {
      await clearOfflineMediaCacheForUser(user.uid);
      await refreshLocalOfflineState();
    } finally {
      setClearingCache(false);
    }
  }

  function selectMediaView(nextView: VaultView) {
    setSection('media');
    setSelectedIds(new Set());
    applyCachedViewOrLoading(`${user.uid}:${nextView}:${category}:${sort}`);
    setView(nextView);
  }

  function handleSignOut() {
    viewCacheRef.current.clear();
    void signOutAndWipeAll();
  }

  function handleGoHome() {
    setSection('media');
    setPreviewItem(null);
    setPreviewQueuedItem(null);
    setSelectedIds(new Set());
    if (view !== 'active' || category !== 'all') {
      applyCachedViewOrLoading(`${user.uid}:active:all:${sort}`);
      setView('active');
      setCategory('all');
    }
    mainRef.current?.scrollTo({ top: 0, behavior: 'smooth' });
  }

  function toggleSelect(id: string) {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }

  const visibleQueuedUploads = useMemo(() => {
    if (view !== 'active') return [];
    const filtered = queuedUploads.filter(
      (q) => category === 'all' || q.category === category
    );
    if (sort === 'largest') {
      return [...filtered].sort((a, b) => b.fileSize - a.fileSize);
    }
    return filtered;
  }, [queuedUploads, view, category, sort]);

  const previewIndex = useMemo(
    () => (previewItem ? items.findIndex((it) => it.id === previewItem.id) : -1),
    [items, previewItem]
  );
  const prevPreviewItem = previewIndex > 0 ? (items[previewIndex - 1] ?? null) : null;
  const nextPreviewItem =
    previewIndex >= 0 && previewIndex < items.length - 1 ? (items[previewIndex + 1] ?? null) : null;

  const usedPct = quota
    ? Math.min(100, Math.round((quota.usedBytes / Math.max(1, quota.quotaBytes)) * 100))
    : 0;

  const totalPendingBadge =
    syncStatus.pendingMediaCount +
    syncStatus.pendingPasswordCount +
    syncStatus.failedMediaCount +
    syncStatus.failedPasswordCount +
    syncStatus.conflictPasswordCount;

  return (
    <div className="flex min-h-[100dvh] w-full max-w-full flex-col overflow-x-clip md:flex-row">
      {/* Mobile Top App Bar */}
      <header className="sticky top-0 z-30 flex w-full max-w-full items-center justify-between gap-2 border-b border-slate-800/80 bg-slate-950/90 px-3 py-2.5 backdrop-blur-xl sm:px-4 sm:py-3 md:hidden">
        <button
          type="button"
          onClick={handleGoHome}
          className="flex min-w-0 flex-1 items-center gap-2 text-left sm:gap-2.5"
        >
          <BrandLogo variant="vault" size="sm" />
          <div className="min-w-0 flex-1">
            <div className="flex items-center gap-1.5">
              <span className="truncate text-sm font-semibold text-white">MediaVault</span>
              {!effectivelyOnline ? (
                <span className="inline-flex shrink-0 items-center gap-1 rounded-full border border-amber-500/35 bg-amber-500/15 px-1.5 py-0.5 text-[9px] font-semibold text-amber-200">
                  <WifiOff className="h-2.5 w-2.5" />
                  Offline
                </span>
              ) : null}
            </div>
            <p className="truncate text-[10px] text-slate-400">{user.email ?? 'Private Vault'}</p>
          </div>
        </button>

        <div className="flex shrink-0 items-center gap-1.5">
          {quota ? (
            <span
              className={`shrink-0 whitespace-nowrap rounded-lg border px-2 py-1 font-mono text-[10px] font-medium leading-none sm:px-2.5 sm:text-[11px] ${
                usedPct >= 95
                  ? 'border-rose-500/40 bg-rose-500/15 text-rose-200'
                  : usedPct >= 80
                    ? 'border-amber-500/40 bg-amber-500/15 text-amber-200'
                    : 'border-slate-800 bg-slate-900/80 text-slate-300'
              }`}
            >
              {formatBytes(quota.usedBytes + (offlineStats?.queuedUploadBytes ?? 0))} /{' '}
              {formatBytes(quota.quotaBytes)}
            </span>
          ) : null}
          {!isInstalled ? (
            <button
              type="button"
              onClick={openInstallModal}
              aria-label="Install MediaVault Mobile App"
              className="inline-flex shrink-0 items-center gap-1 rounded-lg border border-indigo-400/35 bg-indigo-500/15 px-2 py-1.5 text-[11px] font-medium text-indigo-100 sm:px-2.5"
            >
              <Smartphone className="h-3.5 w-3.5 shrink-0" />
              <span className="hidden min-[380px]:inline">Install</span>
            </button>
          ) : null}
          <button
            type="button"
            onClick={handleSignOut}
            aria-label="Sign out"
            className="shrink-0 rounded-lg border border-slate-800 bg-slate-900/70 p-2 text-slate-400 hover:text-white"
          >
            <LogOut className="h-4 w-4" />
          </button>
        </div>
      </header>

      {/* Desktop Sidebar */}
      <aside className="hidden w-64 shrink-0 flex-col justify-between border-r border-slate-800/80 bg-slate-950/90 p-5 md:flex">
        <div>
          <button
            type="button"
            onClick={handleGoHome}
            title="Go to MediaVault Home Dashboard"
            aria-label="Go to MediaVault Home Dashboard"
            className="group mb-6 flex w-full items-center gap-2.5 rounded-xl p-1 -m-1 text-left transition hover:bg-slate-900/70 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-indigo-500/60"
          >
            <BrandLogo variant="vault" size="sm" />
            <div className="min-w-0">
              <h1 className="text-base font-semibold text-white transition group-hover:text-indigo-200">
                MediaVault
              </h1>
              <p className="truncate text-[11px] text-slate-500">{user.email ?? 'Private Vault'}</p>
            </div>
          </button>

          <nav className="space-y-1">
            {(
              [
                {
                  id: 'active',
                  label: 'Library',
                  icon: FolderOpen,
                  count:
                    typeof quota?.countsByStatus.active === 'number'
                      ? quota.countsByStatus.active + queuedUploads.length
                      : queuedUploads.length > 0
                        ? queuedUploads.length
                        : undefined,
                },
                { id: 'archived', label: 'Archive', icon: Archive, count: quota?.countsByStatus.archived },
                { id: 'deleted', label: 'Trash (30d)', icon: Trash2, count: quota?.countsByStatus.deleted },
              ] as const
            ).map(({ id, label, icon: Icon, count }) => (
              <button
                key={id}
                type="button"
                onClick={() => {
                  setSection('media');
                  setSelectedIds(new Set());
                  applyCachedViewOrLoading(`${user.uid}:${id}:${category}:${sort}`);
                  setView(id);
                }}
                className={`flex w-full items-center justify-between rounded-lg px-3 py-2 text-sm font-medium transition ${
                  section === 'media' && view === id
                    ? 'bg-indigo-600/20 text-indigo-300 ring-1 ring-indigo-500/30'
                    : 'text-slate-400 hover:bg-slate-900 hover:text-slate-200'
                }`}
              >
                <span className="flex items-center gap-2.5">
                  <Icon className="h-4 w-4" />
                  {label}
                </span>
                {typeof count === 'number' && (
                  <span className="text-xs text-slate-500">{count}</span>
                )}
              </button>
            ))}

            <div className="pt-3">
              <div className="mb-1.5 px-3 text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                Credentials
              </div>
              <button
                type="button"
                onClick={() => setSection('passwords')}
                className={`flex w-full items-center justify-between rounded-lg px-3 py-2 text-sm font-medium transition ${
                  section === 'passwords'
                    ? 'bg-emerald-600/20 text-emerald-300 ring-1 ring-emerald-500/35'
                    : 'text-slate-400 hover:bg-slate-900 hover:text-slate-200'
                }`}
              >
                <span className="flex items-center gap-2.5">
                  <KeyRound className="h-4 w-4" />
                  Passwords
                </span>
                <span className="flex items-center gap-1">
                  {syncStatus.pendingPasswordCount +
                    syncStatus.failedPasswordCount +
                    syncStatus.conflictPasswordCount >
                  0 ? (
                    <span className="rounded-full bg-amber-500/20 px-1.5 py-0.5 text-[9px] font-semibold text-amber-300">
                      {syncStatus.pendingPasswordCount +
                        syncStatus.failedPasswordCount +
                        syncStatus.conflictPasswordCount}
                    </span>
                  ) : null}
                  <span className="rounded bg-emerald-500/15 px-1.5 py-0.5 font-mono text-[9px] text-emerald-300">
                    E2EE
                  </span>
                </span>
              </button>
            </div>
          </nav>
        </div>

        <div className="mt-6 space-y-3">
          {/* Install Mobile App Card */}
          {!isInstalled ? (
            <button
              type="button"
              onClick={openInstallModal}
              className="flex w-full items-center gap-2.5 rounded-xl border border-indigo-500/30 bg-indigo-500/10 p-3 text-left transition hover:border-indigo-400/50 hover:bg-indigo-500/15"
            >
              <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-indigo-500/20 text-indigo-300">
                <Smartphone className="h-4 w-4" />
              </div>
              <div className="min-w-0">
                <p className="text-xs font-semibold text-indigo-100">Get Mobile App</p>
                <p className="text-[10px] text-indigo-200/70">Install &amp; use offline</p>
              </div>
            </button>
          ) : null}

          {/* Offline Device Storage Summary */}
          {offlineStats &&
          (offlineStats.totalBytes > 0 ||
            offlineStats.hasPasswordCache ||
            totalPendingBadge > 0) ? (
            <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-3 text-[11px]">
              <div className="flex items-center justify-between text-slate-300">
                <span className="flex items-center gap-1.5 font-medium">
                  <CloudOff className="h-3.5 w-3.5 text-sky-400" />
                  Offline Cache
                </span>
                <span className="text-slate-400">{formatBytes(offlineStats.totalBytes)}</span>
              </div>
              <p className="mt-1 text-[10px] text-slate-500">
                {offlineStats.savedFileCount} pinned · {offlineStats.queuedUploadCount} queued
                {offlineStats.hasPasswordCache ? ' · Passwords cached' : ''}
              </p>
              <div className="mt-2 flex items-center gap-1.5">
                {isOnline && totalPendingBadge > 0 ? (
                  <button
                    type="button"
                    disabled={syncStatus.syncing}
                    onClick={() => void triggerSync(true)}
                    className="flex-1 rounded-md bg-indigo-600/80 px-2 py-1 text-[10px] font-semibold text-white hover:bg-indigo-500 disabled:opacity-50"
                  >
                    {syncStatus.syncing ? 'Syncing…' : 'Sync Now'}
                  </button>
                ) : null}
                {offlineStats.thumbnailCount + offlineStats.savedFileCount > 0 ? (
                  <button
                    type="button"
                    disabled={clearingCache}
                    onClick={() => void handleClearOfflineCache()}
                    className="flex-1 rounded-md border border-slate-700 px-2 py-1 text-[10px] font-medium text-slate-300 hover:bg-slate-800 disabled:opacity-50"
                  >
                    {clearingCache ? 'Clearing…' : 'Clear Cache'}
                  </button>
                ) : null}
              </div>
            </div>
          ) : null}

          {/* Cloud Storage Quota */}
          <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-3.5">
            <div className="mb-2 flex items-center justify-between text-xs">
              <span className="flex items-center gap-1.5 font-medium text-slate-300">
                <HardDrive className="h-3.5 w-3.5 text-indigo-400" />
                Storage
              </span>
              <span className="text-slate-400">{usedPct}%</span>
            </div>
            <div className="h-1.5 w-full overflow-hidden rounded-full bg-slate-800">
              <div
                className={`h-full rounded-full ${usedPct > 90 ? 'bg-rose-500' : 'bg-indigo-500'}`}
                style={{ width: `${usedPct}%` }}
              />
            </div>
            <p className="mt-2 text-[11px] text-slate-500">
              {quota
                ? `${formatBytes(quota.usedBytes)} of ${formatBytes(quota.quotaBytes)} used`
                : 'Calculating quota…'}
            </p>
          </div>

          <button
            type="button"
            onClick={handleSignOut}
            className="flex w-full items-center justify-center gap-2 rounded-lg border border-slate-800 px-3 py-2 text-xs font-medium text-slate-400 transition hover:bg-slate-900 hover:text-slate-200"
          >
            <LogOut className="h-3.5 w-3.5" />
            Sign out
          </button>
        </div>
      </aside>

      {/* Main Content */}
      <main
        ref={mainRef}
        className="min-w-0 flex-1 overflow-x-clip overflow-y-auto px-3.5 py-4 pb-24 sm:px-5 sm:py-5 md:p-8 md:pb-8"
      >
        <div className="mx-auto mb-4 w-full min-w-0 max-w-6xl sm:mb-5">
          <OfflineStatusBar
            isOnline={isOnline}
            isOfflineSession={isOfflineSession}
            syncStatus={syncStatus}
            onSyncNow={() => void triggerSync(true)}
          />
        </div>

        {section === 'passwords' ? (
          <SectionErrorBoundary
            title="Unable to display Password Vault"
            fallbackActionLabel="Back to Library"
            onFallbackAction={() => setSection('media')}
          >
            <PasswordVault
              key={user.uid}
              user={user}
              isOnline={effectivelyOnline}
              onTriggerSync={() => void triggerSync(true)}
            />
          </SectionErrorBoundary>
        ) : (
          <div className="mx-auto w-full min-w-0 max-w-6xl space-y-5 sm:space-y-6">
            {/* Upload Dropzone (Library view — includes 10 GB capacity indicator + live upload progress) */}
            {view === 'active' && (
              <UploadDropzone
                user={user}
                isOnline={effectivelyOnline}
                quota={quota}
                queuedOfflineBytes={offlineStats?.queuedUploadBytes ?? 0}
                onItemUploaded={handleItemUploaded}
                onOfflineItemQueued={() => void refreshLocalOfflineState()}
                onUploadComplete={() => {
                  void loadQuota();
                  void refreshLocalOfflineState();
                }}
              />
            )}

            {/* Filter & Batch Toolbar */}
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex flex-wrap items-center gap-1.5">
                {(
                  [
                    { id: 'all', label: 'All' },
                    { id: 'image', label: 'Images' },
                    { id: 'video', label: 'Videos' },
                    { id: 'file', label: 'Files' },
                  ] as const
                ).map((tab) => (
                  <button
                    key={tab.id}
                    type="button"
                    onClick={() => {
                      setSelectedIds(new Set());
                      applyCachedViewOrLoading(`${user.uid}:${view}:${tab.id}:${sort}`);
                      setCategory(tab.id);
                    }}
                    className={`rounded-lg px-3 py-1.5 text-xs font-medium transition ${
                      category === tab.id
                        ? 'bg-slate-200 text-slate-950'
                        : 'bg-slate-900 text-slate-400 hover:bg-slate-800 hover:text-slate-200'
                    }`}
                  >
                    {tab.label}
                  </button>
                ))}
              </div>

              <div className="flex flex-wrap items-center gap-2">
                {selectedIds.size > 0 && effectivelyOnline && (
                  <div className="flex flex-wrap items-center gap-1.5 rounded-lg border border-indigo-500/40 bg-indigo-500/10 px-2.5 py-1 text-xs">
                    <span className="font-medium text-indigo-200">{selectedIds.size} selected</span>
                    {view === 'active' && (
                      <button
                        type="button"
                        onClick={() => void handleBatchAction('archive')}
                        className="rounded px-2 py-0.5 text-slate-200 hover:bg-slate-800"
                      >
                        Archive
                      </button>
                    )}
                    {view === 'archived' && (
                      <button
                        type="button"
                        onClick={() => void handleBatchAction('unarchive')}
                        className="rounded px-2 py-0.5 text-slate-200 hover:bg-slate-800"
                      >
                        Unarchive
                      </button>
                    )}
                    {view !== 'deleted' ? (
                      <button
                        type="button"
                        onClick={() => void handleBatchAction('trash')}
                        className="rounded px-2 py-0.5 text-rose-300 hover:bg-rose-500/20"
                      >
                        Trash
                      </button>
                    ) : (
                      <>
                        <button
                          type="button"
                          onClick={() => void handleBatchAction('restore')}
                          className="inline-flex items-center gap-1 rounded px-2 py-0.5 text-emerald-300 hover:bg-emerald-500/20"
                        >
                          <RotateCcw className="h-3 w-3" />
                          Restore
                        </button>
                        <button
                          type="button"
                          onClick={() => void handleBatchAction('permanent_delete')}
                          className="rounded bg-rose-600 px-2 py-0.5 text-white hover:bg-rose-500"
                        >
                          Delete Forever
                        </button>
                      </>
                    )}
                  </div>
                )}

                <select
                  aria-label="Sort media"
                  value={sort}
                  onChange={(e) => {
                    const nextSort = e.target.value as 'newest' | 'largest';
                    setSelectedIds(new Set());
                    applyCachedViewOrLoading(`${user.uid}:${view}:${category}:${nextSort}`);
                    setSort(nextSort);
                  }}
                  className="rounded-lg border border-slate-800 bg-slate-900 px-3 py-1.5 text-xs text-slate-300 outline-none focus:border-indigo-500"
                >
                  <option value="newest">Newest first</option>
                  <option value="largest">Largest first</option>
                </select>
              </div>
            </div>

            {view === 'deleted' && (
              <div className="rounded-xl border border-amber-500/30 bg-amber-500/10 px-4 py-2.5 text-xs text-amber-200">
                Items in Trash are permanently purged from Cloudflare R2 and PostgreSQL after 30 days.
              </div>
            )}

            {error && (
              <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-sm text-rose-200">
                {error}
              </div>
            )}

            {/* Media Grid */}
            {loading && visibleQueuedUploads.length === 0 ? (
              <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 sm:gap-4 lg:grid-cols-4">
                {Array.from({ length: 8 }).map((_, idx) => (
                  <div
                    key={idx}
                    className="aspect-square animate-pulse rounded-xl border border-slate-800 bg-slate-900/60"
                  />
                ))}
              </div>
            ) : items.length === 0 && visibleQueuedUploads.length === 0 ? (
              <div className="flex flex-col items-center justify-center rounded-2xl border border-slate-800/80 bg-slate-900/30 py-20 text-center">
                <ImageIcon className="mb-3 h-10 w-10 text-slate-600" />
                <p className="text-sm font-medium text-slate-300">
                  {!effectivelyOnline
                    ? 'No cached items in this view yet'
                    : 'No items in this view yet'}
                </p>
                <p className="mt-1 max-w-sm px-4 text-xs text-slate-500">
                  {view === 'active'
                    ? 'Upload images, videos, or documents above — uploads work even offline and sync automatically.'
                    : 'Items you move here will appear in this list.'}
                </p>
              </div>
            ) : (
              <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 sm:gap-4 lg:grid-cols-4">
                {/* Pending Offline Uploads */}
                {visibleQueuedUploads.map((qItem) => {
                  const durationLabel = formatDuration(qItem.durationMs);
                  const previewThumbBlob =
                    qItem.thumbBlob ?? (qItem.category === 'image' ? qItem.fileBlob : null);
                  return (
                    <div
                      key={`queued:${qItem.localId}`}
                      className={`group relative overflow-hidden rounded-xl border bg-slate-900/70 transition ${
                        qItem.syncStatus === 'failed'
                          ? 'border-rose-500/50'
                          : 'border-amber-500/40'
                      }`}
                    >
                      <div className="absolute left-2 top-2 z-10 flex items-center gap-1 rounded-md bg-black/75 px-2 py-0.5 text-[10px] font-semibold backdrop-blur-sm">
                        {qItem.syncStatus === 'failed' ? (
                          <>
                            <AlertTriangle className="h-3 w-3 text-rose-400" />
                            <span className="text-rose-200">Sync failed</span>
                          </>
                        ) : qItem.syncStatus === 'syncing' ? (
                          <>
                            <RefreshCw className="h-3 w-3 animate-spin text-indigo-300" />
                            <span className="text-indigo-200">Syncing…</span>
                          </>
                        ) : (
                          <>
                            <CloudOff className="h-3 w-3 text-amber-300" />
                            <span className="text-amber-200">Waiting to sync</span>
                          </>
                        )}
                      </div>

                      <div
                        onClick={() => {
                          setPreviewItem(null);
                          setPreviewQueuedItem(qItem);
                        }}
                        role="button"
                        tabIndex={0}
                        onKeyDown={(e) => {
                          if (e.key === 'Enter' || e.key === ' ') {
                            setPreviewItem(null);
                            setPreviewQueuedItem(qItem);
                          }
                        }}
                        className="relative aspect-square w-full cursor-pointer overflow-hidden bg-slate-950"
                      >
                        <OfflineAwareThumb
                          cachedBlob={previewThumbBlob}
                          alt={qItem.originalName}
                          category={qItem.category}
                          eager
                        />
                        {qItem.category === 'video' ? (
                          <div className="pointer-events-none absolute bottom-2 right-2 flex items-center gap-1 rounded-md bg-black/75 px-1.5 py-0.5 text-[10px] font-medium text-white backdrop-blur-sm">
                            <Play className="h-2.5 w-2.5 fill-current" />
                            <span>{durationLabel ?? 'Video'}</span>
                          </div>
                        ) : null}
                      </div>

                      <div className="p-2.5">
                        <p className="truncate text-xs font-medium text-slate-200">
                          {qItem.originalName}
                        </p>
                        <p className="mt-0.5 truncate text-[11px] text-amber-300/80">
                          {qItem.lastError ?? `${formatBytes(qItem.fileSize)} · On device`}
                        </p>
                      </div>
                    </div>
                  );
                })}

                {/* Cloud / Cached Media Items */}
                {items.map((item, idx) => {
                  const isSelected = selectedIds.has(item.id);
                  const isSavedOffline = savedMediaIds.has(item.id);
                  const isAboveFold = idx < 8;
                  const durationLabel = formatDuration(item.durationMs);
                  const cachedThumb = cachedThumbs.get(item.id) ?? null;

                  return (
                    <div
                      key={item.id}
                      onMouseEnter={() => schedulePrefetch(item)}
                      onMouseLeave={cancelScheduledPrefetch}
                      onFocus={() => schedulePrefetch(item)}
                      className={`group relative overflow-hidden rounded-xl border bg-slate-900/60 transition [content-visibility:auto] [contain-intrinsic-size:240px_280px] ${
                        isSelected
                          ? 'border-indigo-500 ring-2 ring-indigo-500/40'
                          : 'border-slate-800 hover:border-slate-700'
                      }`}
                    >
                      {effectivelyOnline ? (
                        <button
                          type="button"
                          aria-label={`Select ${item.originalName}`}
                          onClick={(e) => {
                            e.stopPropagation();
                            toggleSelect(item.id);
                          }}
                          className="absolute left-2.5 top-2.5 z-10 rounded-md bg-black/60 p-1 text-slate-200 backdrop-blur-sm transition hover:bg-black/80"
                        >
                          {isSelected ? (
                            <CheckSquare className="h-4 w-4 text-indigo-400" />
                          ) : (
                            <Square className="h-4 w-4 opacity-70 group-hover:opacity-100" />
                          )}
                        </button>
                      ) : null}

                      {isSavedOffline ? (
                        <div
                          title="Available offline"
                          className="pointer-events-none absolute right-2 top-2 z-10 inline-flex items-center gap-1 rounded-md bg-emerald-950/85 px-1.5 py-0.5 text-[10px] font-medium text-emerald-300 ring-1 ring-emerald-500/40 backdrop-blur-sm"
                        >
                          <CheckCircle2 className="h-3 w-3" />
                          <span className="hidden sm:inline">Offline</span>
                        </div>
                      ) : null}

                      <div
                        onClick={() => {
                          setPreviewQueuedItem(null);
                          setPreviewItem(item);
                        }}
                        role="button"
                        tabIndex={0}
                        onKeyDown={(e) => {
                          if (e.key === 'Enter' || e.key === ' ') {
                            setPreviewQueuedItem(null);
                            setPreviewItem(item);
                          }
                        }}
                        className="relative aspect-square w-full cursor-pointer overflow-hidden bg-slate-950"
                      >
                        <OfflineAwareThumb
                          remoteUrl={effectivelyOnline ? item.thumbnailUrl : null}
                          cachedBlob={cachedThumb}
                          alt={item.originalName}
                          category={item.category}
                          eager={isAboveFold}
                        />

                        {item.category === 'video' ? (
                          <div className="pointer-events-none absolute bottom-2 right-2 flex items-center gap-1 rounded-md bg-black/75 px-1.5 py-0.5 text-[10px] font-medium text-white backdrop-blur-sm">
                            <Play className="h-2.5 w-2.5 fill-current" />
                            <span>{durationLabel ?? 'Video'}</span>
                          </div>
                        ) : null}
                      </div>

                      <div className="p-2.5">
                        <p className="truncate text-xs font-medium text-slate-200">
                          {item.originalName}
                        </p>
                        <p className="mt-0.5 text-[11px] text-slate-500">
                          {formatBytes(item.fileSize)}
                        </p>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}

            {/* Cursor Pagination Sentinel */}
            <div ref={sentinelRef} className="flex justify-center py-4">
              {loadingMore && <span className="text-xs text-slate-400">Loading more…</span>}
              {!loadingMore && nextCursor && effectivelyOnline && (
                <button
                  type="button"
                  onClick={() => void loadPage(nextCursor, true)}
                  className="rounded-lg border border-slate-800 bg-slate-900 px-4 py-2 text-xs font-medium text-slate-300 hover:bg-slate-800"
                >
                  Load more
                </button>
              )}
            </div>
          </div>
        )}
      </main>

      {/* Mobile Native-Feel Bottom Navigation Bar */}
      <nav
        aria-label="Mobile navigation"
        className="fixed inset-x-0 bottom-0 z-30 flex items-center justify-around border-t border-slate-800/90 bg-slate-950/95 px-2 pt-2 pb-[max(0.5rem,env(safe-area-inset-bottom))] backdrop-blur-xl md:hidden"
      >
        <button
          type="button"
          onClick={() => selectMediaView('active')}
          className={`flex min-w-0 flex-1 flex-col items-center gap-0.5 rounded-xl py-1 text-[10px] font-medium transition ${
            section === 'media' && view === 'active'
              ? 'text-indigo-300'
              : 'text-slate-400 hover:text-slate-200'
          }`}
        >
          <span className="relative inline-flex">
            <FolderOpen className="h-5 w-5" />
            {queuedUploads.length > 0 ? (
              <span className="absolute -right-2.5 -top-1.5 flex h-4 min-w-4 items-center justify-center rounded-full bg-amber-500 px-1 text-[9px] font-bold text-slate-950">
                {queuedUploads.length}
              </span>
            ) : null}
          </span>
          <span className="truncate">Library</span>
        </button>

        <button
          type="button"
          onClick={() => selectMediaView('archived')}
          className={`flex min-w-0 flex-1 flex-col items-center gap-0.5 rounded-xl py-1 text-[10px] font-medium transition ${
            section === 'media' && view === 'archived'
              ? 'text-indigo-300'
              : 'text-slate-400 hover:text-slate-200'
          }`}
        >
          <Archive className="h-5 w-5" />
          <span className="truncate">Archive</span>
        </button>

        <button
          type="button"
          onClick={() => selectMediaView('deleted')}
          className={`flex min-w-0 flex-1 flex-col items-center gap-0.5 rounded-xl py-1 text-[10px] font-medium transition ${
            section === 'media' && view === 'deleted'
              ? 'text-indigo-300'
              : 'text-slate-400 hover:text-slate-200'
          }`}
        >
          <Trash2 className="h-5 w-5" />
          <span className="truncate">Trash</span>
        </button>

        <button
          type="button"
          onClick={() => setSection('passwords')}
          className={`flex min-w-0 flex-1 flex-col items-center gap-0.5 rounded-xl py-1 text-[10px] font-medium transition ${
            section === 'passwords'
              ? 'text-emerald-300'
              : 'text-slate-400 hover:text-slate-200'
          }`}
        >
          <span className="relative inline-flex">
            <KeyRound className="h-5 w-5" />
            {syncStatus.pendingPasswordCount +
              syncStatus.failedPasswordCount +
              syncStatus.conflictPasswordCount >
            0 ? (
              <span className="absolute -right-2.5 -top-1.5 flex h-4 min-w-4 items-center justify-center rounded-full bg-amber-500 px-1 text-[9px] font-bold text-slate-950">
                {syncStatus.pendingPasswordCount +
                  syncStatus.failedPasswordCount +
                  syncStatus.conflictPasswordCount}
              </span>
            ) : null}
          </span>
          <span className="truncate">Passwords</span>
        </button>
      </nav>

      {(previewItem || previewQueuedItem) && (
        <MediaPreviewModal
          key={previewQueuedItem ? `queued:${previewQueuedItem.localId}` : previewItem!.id}
          user={user}
          isOnline={effectivelyOnline}
          item={previewItem}
          queuedItem={previewQueuedItem}
          prevItem={previewItem ? prevPreviewItem : null}
          nextItem={previewItem ? nextPreviewItem : null}
          onNavigate={(next) => {
            setPreviewQueuedItem(null);
            setPreviewItem(next);
          }}
          onClose={() => {
            setPreviewItem(null);
            setPreviewQueuedItem(null);
          }}
          onAction={handleSingleAction}
          onSavedOfflineChange={() => void refreshLocalOfflineState()}
          onRemoveQueued={handleRemoveQueuedUpload}
          onRetryQueued={async () => {
            await triggerSync(true);
          }}
        />
      )}
    </div>
  );
}
