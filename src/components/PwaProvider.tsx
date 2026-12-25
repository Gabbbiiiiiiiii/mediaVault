'use client';

import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useRef,
  useState,
  useSyncExternalStore,
  type ReactNode,
} from 'react';
import { RefreshCw, X } from 'lucide-react';
import { MobileInstallModal } from './MobileInstallModal';

interface BeforeInstallPromptEvent extends Event {
  readonly platforms: string[];
  readonly userChoice: Promise<{ outcome: 'accepted' | 'dismissed'; platform: string }>;
  prompt(): Promise<void>;
}

export interface PwaContextValue {
  isOnline: boolean;
  isInstalled: boolean;
  isIOS: boolean;
  isMobile: boolean;
  canPromptInstall: boolean;
  installModalOpen: boolean;
  updateAvailable: boolean;
  openInstallModal: () => void;
  closeInstallModal: () => void;
  promptInstall: () => Promise<'accepted' | 'dismissed' | 'unavailable'>;
  applyUpdate: () => void;
  warmServiceWorkerShell: () => void;
  warmLoadedAssets: () => void;
}

const PwaContext = createContext<PwaContextValue>({
  isOnline: true,
  isInstalled: false,
  isIOS: false,
  isMobile: false,
  canPromptInstall: false,
  installModalOpen: false,
  updateAvailable: false,
  openInstallModal: () => {},
  closeInstallModal: () => {},
  promptInstall: async () => 'unavailable',
  applyUpdate: () => {},
  warmServiceWorkerShell: () => {},
  warmLoadedAssets: () => {},
});

export function usePwa(): PwaContextValue {
  return useContext(PwaContext);
}

const noopSubscribe = () => () => {};

function subscribeOnline(cb: () => void) {
  window.addEventListener('online', cb);
  window.addEventListener('offline', cb);
  return () => {
    window.removeEventListener('online', cb);
    window.removeEventListener('offline', cb);
  };
}

function getOnlineSnapshot(): boolean {
  return typeof navigator !== 'undefined' ? navigator.onLine : true;
}

function subscribeStandalone(cb: () => void) {
  const mql = window.matchMedia('(display-mode: standalone)');
  mql.addEventListener?.('change', cb);
  window.addEventListener('appinstalled', cb);
  return () => {
    mql.removeEventListener?.('change', cb);
    window.removeEventListener('appinstalled', cb);
  };
}

function getStandaloneSnapshot(): boolean {
  if (typeof window === 'undefined') return false;
  const standaloneMedia = window.matchMedia('(display-mode: standalone)').matches;
  const standaloneIOS = Boolean((navigator as Navigator & { standalone?: boolean }).standalone);
  return standaloneMedia || standaloneIOS;
}

function getIsIOSSnapshot(): boolean {
  if (typeof navigator === 'undefined') return false;
  const ua = navigator.userAgent || '';
  return (
    /iPad|iPhone|iPod/.test(ua) ||
    (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1)
  );
}

function getIsMobileSnapshot(): boolean {
  if (typeof navigator === 'undefined') return false;
  if (getIsIOSSnapshot()) return true;
  return /Android|Mobile|Silk|Kindle/i.test(navigator.userAgent || '');
}

export function PwaProvider({ children }: { children: ReactNode }) {
  const isOnline = useSyncExternalStore(subscribeOnline, getOnlineSnapshot, () => true);
  const standaloneDetected = useSyncExternalStore(
    subscribeStandalone,
    getStandaloneSnapshot,
    () => false
  );
  const isIOS = useSyncExternalStore(noopSubscribe, getIsIOSSnapshot, () => false);
  const isMobile = useSyncExternalStore(noopSubscribe, getIsMobileSnapshot, () => false);

  const [installedOverride, setInstalledOverride] = useState(false);
  const [deferredPrompt, setDeferredPrompt] = useState<BeforeInstallPromptEvent | null>(null);
  const [installModalOpen, setInstallModalOpen] = useState(false);
  const [waitingWorker, setWaitingWorker] = useState<ServiceWorker | null>(null);
  const [dismissedUpdate, setDismissedUpdate] = useState(false);

  const refreshingRef = useRef(false);
  const isInstalled = standaloneDetected || installedOverride;

  useEffect(() => {
    if (typeof window === 'undefined') return;

    const onBeforeInstall = (ev: Event) => {
      ev.preventDefault();
      setDeferredPrompt(ev as BeforeInstallPromptEvent);
    };
    const onAppInstalled = () => {
      setInstalledOverride(true);
      setDeferredPrompt(null);
      setInstallModalOpen(false);
    };

    window.addEventListener('beforeinstallprompt', onBeforeInstall);
    window.addEventListener('appinstalled', onAppInstalled);

    // Register Service Worker strictly on non-admin routes
    const isAdminPath =
      window.location.pathname === '/admin' || window.location.pathname.startsWith('/admin/');

    if (!isAdminPath && 'serviceWorker' in navigator) {
      navigator.serviceWorker
        .register('/sw.js', { scope: '/', updateViaCache: 'none' })
        .then((reg) => {
          if (reg.waiting && navigator.serviceWorker.controller) {
            setWaitingWorker(reg.waiting);
          }

          reg.addEventListener('updatefound', () => {
            const installing = reg.installing;
            if (!installing) return;
            installing.addEventListener('statechange', () => {
              if (installing.state === 'installed' && navigator.serviceWorker.controller) {
                setWaitingWorker(installing);
                setDismissedUpdate(false);
              }
            });
          });
        })
        .catch(() => {
          // Non-fatal: SW unavailable in unsupported/private browser contexts
        });
    }

    return () => {
      window.removeEventListener('beforeinstallprompt', onBeforeInstall);
      window.removeEventListener('appinstalled', onAppInstalled);
    };
  }, []);

  const promptInstall = useCallback(async (): Promise<'accepted' | 'dismissed' | 'unavailable'> => {
    if (!deferredPrompt) return 'unavailable';
    try {
      await deferredPrompt.prompt();
      const choice = await deferredPrompt.userChoice;
      setDeferredPrompt(null);
      if (choice.outcome === 'accepted') {
        setInstallModalOpen(false);
      }
      return choice.outcome;
    } catch {
      return 'unavailable';
    }
  }, [deferredPrompt]);

  const applyUpdate = useCallback(() => {
    if (!waitingWorker || typeof navigator === 'undefined' || !('serviceWorker' in navigator)) {
      return;
    }
    navigator.serviceWorker.addEventListener(
      'controllerchange',
      () => {
        if (refreshingRef.current) return;
        refreshingRef.current = true;
        window.location.reload();
      },
      { once: true }
    );
    waitingWorker.postMessage({ type: 'SKIP_WAITING' });
  }, [waitingWorker]);

  const warmLoadedAssets = useCallback(() => {
    if (typeof window === 'undefined' || typeof navigator === 'undefined') return;
    if (!('serviceWorker' in navigator) || !navigator.onLine) return;
    const isAdminPath =
      window.location.pathname === '/admin' || window.location.pathname.startsWith('/admin/');
    if (isAdminPath) return;

    const urls = new Set<string>();
    const origin = window.location.origin;
    const collect = (raw: string | null | undefined) => {
      if (!raw) return;
      try {
        const parsed = new URL(raw, origin);
        if (parsed.origin === origin && parsed.pathname.startsWith('/_next/static/')) {
          urls.add(parsed.href);
        }
      } catch {
        // Ignore invalid URLs
      }
    };

    document.querySelectorAll('script[src]').forEach((el) => collect(el.getAttribute('src')));
    document
      .querySelectorAll('link[rel="stylesheet"][href], link[rel="preload"][href]')
      .forEach((el) => collect(el.getAttribute('href')));

    if (typeof performance !== 'undefined' && typeof performance.getEntriesByType === 'function') {
      for (const entry of performance.getEntriesByType('resource')) {
        collect(entry.name);
      }
    }

    if (urls.size === 0) return;
    void navigator.serviceWorker.ready
      .then((reg) => {
        const target = navigator.serviceWorker.controller ?? reg.active;
        target?.postMessage({ type: 'WARM_ASSETS', urls: Array.from(urls) });
      })
      .catch(() => undefined);
  }, []);

  const warmServiceWorkerShell = useCallback(() => {
    if (typeof navigator === 'undefined' || !('serviceWorker' in navigator)) return;
    void navigator.serviceWorker.ready
      .then((reg) => {
        const target = navigator.serviceWorker.controller ?? reg.active;
        target?.postMessage({ type: 'WARM_SHELL' });
      })
      .catch(() => undefined);
    warmLoadedAssets();
  }, [warmLoadedAssets]);

  const openInstallModal = useCallback(() => setInstallModalOpen(true), []);
  const closeInstallModal = useCallback(() => setInstallModalOpen(false), []);

  const value: PwaContextValue = {
    isOnline,
    isInstalled,
    isIOS,
    isMobile,
    canPromptInstall: Boolean(deferredPrompt),
    installModalOpen,
    updateAvailable: Boolean(waitingWorker),
    openInstallModal,
    closeInstallModal,
    promptInstall,
    applyUpdate,
    warmServiceWorkerShell,
    warmLoadedAssets,
  };

  return (
    <PwaContext.Provider value={value}>
      {children}

      {installModalOpen ? <MobileInstallModal /> : null}

      {waitingWorker && !dismissedUpdate ? (
        <div
          role="status"
          className="fixed bottom-20 left-1/2 z-50 flex w-[calc(100%-2rem)] max-w-md -translate-x-1/2 items-center justify-between gap-3 rounded-2xl border border-indigo-400/35 bg-slate-950/95 px-4 py-3 text-xs text-slate-200 shadow-2xl backdrop-blur-xl md:bottom-5"
        >
          <span className="font-medium">A new MediaVault update is ready.</span>
          <div className="flex items-center gap-1.5">
            <button
              type="button"
              onClick={applyUpdate}
              className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-3 py-1.5 font-semibold text-white transition hover:bg-indigo-500"
            >
              <RefreshCw className="h-3.5 w-3.5" />
              Reload
            </button>
            <button
              type="button"
              onClick={() => setDismissedUpdate(true)}
              aria-label="Dismiss update notice"
              className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-800 hover:text-white"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>
      ) : null}
    </PwaContext.Provider>
  );
}
