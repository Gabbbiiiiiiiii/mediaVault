'use client';

import dynamic from 'next/dynamic';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { signOut, type User } from 'firebase/auth';
import {
  Archive,
  CheckSquare,
  FileText,
  Film,
  FolderOpen,
  HardDrive,
  Image as ImageIcon,
  KeyRound,
  LogOut,
  Play,
  RotateCcw,
  Square,
  Trash2,
} from 'lucide-react';
import { BrandLogo } from './BrandLogo';
import {
  clearMediaUrlCache,
  fetchQuotaSummary,
  invalidateMediaUrlCache,
  listMedia,
  mutateMediaBatch,
  mutateMediaItem,
  prefetchMediaAccessUrl,
} from '@/lib/api-client';
import { formatBytes, formatDuration } from '@/lib/client-media';
import { getFirebaseClientAuth } from '@/lib/firebase-client';
import type { PublicMediaItem } from '@/lib/media-handlers';
import type { QuotaSummary } from '@/lib/media-repo';
import type { MediaAction } from '@/lib/validation';
import { MediaPreviewModal } from './MediaPreviewModal';
import { UploadDropzone } from './UploadDropzone';

const PasswordVault = dynamic(
  () => import('./PasswordVault').then((mod) => mod.PasswordVault),
  {
    ssr: false,
    loading: () => (
      <div className="mx-auto max-w-5xl py-16 text-center text-sm text-slate-400">
        Loading Password Vault…
      </div>
    ),
  }
);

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
// Thumbnail presigned URLs are valid 600s; reuse cached grid views up to 7 min with background refresh
const VIEW_CACHE_MAX_AGE_MS = 420_000;
const HOVER_PREFETCH_DELAY_MS = 120;

export function VaultDashboard({ user }: { user: User }) {
  const [section, setSection] = useState<VaultSection>('media');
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

  const sentinelRef = useRef<HTMLDivElement | null>(null);
  const mainRef = useRef<HTMLElement | null>(null);
  const viewCacheRef = useRef<Map<string, CachedMediaPage>>(new Map());
  const hoverTimerRef = useRef<number | null>(null);

  const currentCacheKey = `${user.uid}:${view}:${category}:${sort}`;

  const loadQuota = useCallback(async () => {
    try {
      const q = await fetchQuotaSummary(user);
      setQuota(q);
    } catch {
      // Non-fatal
    }
  }, [user]);

  const loadPage = useCallback(
    async (cursorToLoad: string | null, append: boolean, silent = false) => {
      if (append) setLoadingMore(true);
      else if (!silent) setLoading(true);
      setError(null);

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
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Failed to load vault items');
      } finally {
        setLoading(false);
        setLoadingMore(false);
      }
    },
    [user, view, category, sort, currentCacheKey]
  );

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
        if (quotaRes) setQuota(quotaRes);
        setError(null);
      })
      .catch((err) => {
        if (cancelled) return;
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
  }, [user, view, category, sort, currentCacheKey]);

  // Clear hover prefetch timer on unmount
  useEffect(() => {
    return () => {
      if (hoverTimerRef.current !== null) {
        window.clearTimeout(hoverTimerRef.current);
        hoverTimerRef.current = null;
      }
    };
  }, []);

  // Cursor-based infinite scroll sentinel (preloads 500px ahead so scrolling feels seamless)
  useEffect(() => {
    const el = sentinelRef.current;
    if (!el || !nextCursor || loading || loadingMore) return;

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
  }, [nextCursor, loading, loadingMore, loadPage]);

  const schedulePrefetch = useCallback(
    (item: PublicMediaItem) => {
      if (hoverTimerRef.current !== null) {
        window.clearTimeout(hoverTimerRef.current);
      }
      hoverTimerRef.current = window.setTimeout(() => {
        hoverTimerRef.current = null;
        prefetchMediaAccessUrl(user, item);
      }, HOVER_PREFETCH_DELAY_MS);
    },
    [user]
  );

  const cancelScheduledPrefetch = useCallback(() => {
    if (hoverTimerRef.current !== null) {
      window.clearTimeout(hoverTimerRef.current);
      hoverTimerRef.current = null;
    }
  }, []);

  // Immediately insert each completed upload into the live grid without waiting for a full refetch
  const handleItemUploaded = useCallback(
    (uploaded: PublicMediaItem) => {
      // Invalidate other cached views so Archive/category counts stay fresh
      viewCacheRef.current.clear();

      setQuota((prev) => {
        if (!prev) return prev;
        return {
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
    [view, category, sort, currentCacheKey, nextCursor]
  );

  async function refreshAll(silent = false) {
    setSelectedIds(new Set());
    viewCacheRef.current.clear();
    await Promise.all([loadPage(null, false, silent), loadQuota()]);
  }

  async function handleSingleAction(id: string, action: MediaAction) {
    await mutateMediaItem(user, id, action);
    if (action === 'permanent_delete') {
      invalidateMediaUrlCache(id);
    }
    await refreshAll(true);
  }

  async function handleBatchAction(action: MediaAction) {
    const ids = Array.from(selectedIds);
    if (ids.length === 0) return;
    await mutateMediaBatch(user, ids, action);
    if (action === 'permanent_delete') {
      for (const id of ids) invalidateMediaUrlCache(id);
    }
    await refreshAll(true);
  }

  function handleSignOut() {
    clearMediaUrlCache();
    viewCacheRef.current.clear();
    void signOut(getFirebaseClientAuth());
  }

  function handleGoHome() {
    setSection('media');
    setPreviewItem(null);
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

  return (
    <div className="flex min-h-screen flex-col md:flex-row">
      {/* Sidebar */}
      <aside className="flex w-full shrink-0 flex-col justify-between border-b border-slate-800/80 bg-slate-950/90 p-5 md:w-64 md:border-b-0 md:border-r">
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
                { id: 'active', label: 'Library', icon: FolderOpen, count: quota?.countsByStatus.active },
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
                <span className="rounded bg-emerald-500/15 px-1.5 py-0.5 font-mono text-[9px] text-emerald-300">
                  E2EE
                </span>
              </button>
            </div>
          </nav>
        </div>

        <div className="mt-6 space-y-4">
          {/* Storage Quota */}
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
      <main ref={mainRef} className="flex-1 overflow-y-auto p-5 md:p-8">
        {section === 'passwords' ? (
          <PasswordVault key={user.uid} user={user} />
        ) : (
        <div className="mx-auto max-w-6xl space-y-6">
          {/* Upload Dropzone (Library view) */}
          {view === 'active' && (
            <UploadDropzone
              user={user}
              onItemUploaded={handleItemUploaded}
              onUploadComplete={() => void loadQuota()}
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

            <div className="flex items-center gap-2">
              {selectedIds.size > 0 && (
                <div className="flex items-center gap-1.5 rounded-lg border border-indigo-500/40 bg-indigo-500/10 px-2.5 py-1 text-xs">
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
          {loading ? (
            <div className="grid grid-cols-2 gap-4 sm:grid-cols-3 lg:grid-cols-4">
              {Array.from({ length: 8 }).map((_, idx) => (
                <div
                  key={idx}
                  className="aspect-square animate-pulse rounded-xl border border-slate-800 bg-slate-900/60"
                />
              ))}
            </div>
          ) : items.length === 0 ? (
            <div className="flex flex-col items-center justify-center rounded-2xl border border-slate-800/80 bg-slate-900/30 py-20 text-center">
              <ImageIcon className="mb-3 h-10 w-10 text-slate-600" />
              <p className="text-sm font-medium text-slate-300">No items in this view yet</p>
              <p className="mt-1 text-xs text-slate-500">
                {view === 'active'
                  ? 'Upload images, videos, or documents above to get started.'
                  : 'Items you move here will appear in this list.'}
              </p>
            </div>
          ) : (
            <div className="grid grid-cols-2 gap-4 sm:grid-cols-3 lg:grid-cols-4">
              {items.map((item, idx) => {
                const isSelected = selectedIds.has(item.id);
                const isAboveFold = idx < 8;
                const durationLabel = formatDuration(item.durationMs);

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

                    <div
                      onClick={() => setPreviewItem(item)}
                      role="button"
                      tabIndex={0}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter' || e.key === ' ') setPreviewItem(item);
                      }}
                      className="relative aspect-square w-full cursor-pointer overflow-hidden bg-slate-950"
                    >
                      {item.thumbnailUrl ? (
                        /* eslint-disable-next-line @next/next/no-img-element */
                        <img
                          src={item.thumbnailUrl}
                          alt={item.originalName}
                          loading={isAboveFold ? 'eager' : 'lazy'}
                          fetchPriority={isAboveFold ? 'high' : 'auto'}
                          decoding="async"
                          referrerPolicy="no-referrer"
                          className="h-full w-full object-cover transition duration-300 group-hover:scale-105"
                        />
                      ) : (
                        <div className="flex h-full w-full flex-col items-center justify-center gap-2 text-slate-500">
                          {item.category === 'video' ? (
                            <Film className="h-9 w-9 text-indigo-400/70" />
                          ) : item.category === 'image' ? (
                            <ImageIcon className="h-9 w-9 text-indigo-400/70" />
                          ) : (
                            <FileText className="h-9 w-9 text-slate-400/70" />
                          )}
                          <span className="px-3 text-[11px] uppercase tracking-wide text-slate-500">
                            {item.category}
                          </span>
                        </div>
                      )}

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
            {!loadingMore && nextCursor && (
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

      {previewItem && (
        <MediaPreviewModal
          key={previewItem.id}
          user={user}
          item={previewItem}
          prevItem={prevPreviewItem}
          nextItem={nextPreviewItem}
          onNavigate={(next) => setPreviewItem(next)}
          onClose={() => setPreviewItem(null)}
          onAction={handleSingleAction}
        />
      )}
    </div>
  );
}
