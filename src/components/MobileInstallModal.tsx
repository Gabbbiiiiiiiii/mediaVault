'use client';

import { useEffect, useState } from 'react';
import {
  CheckCircle2,
  CloudUpload,
  Download,
  KeyRound,
  PlusSquare,
  Share,
  ShieldCheck,
  Smartphone,
  WifiOff,
  X,
} from 'lucide-react';
import { BrandLogo } from './BrandLogo';
import { LocalQrCode } from './LocalQrCode';
import { usePwa } from './PwaProvider';

export function MobileInstallModal() {
  const {
    isInstalled,
    isIOS,
    isMobile,
    canPromptInstall,
    closeInstallModal,
    promptInstall,
  } = usePwa();

  const [installUrl] = useState(() =>
    typeof window !== 'undefined' ? `${window.location.origin}/` : ''
  );
  const [installing, setInstalling] = useState(false);
  const [statusNote, setStatusNote] = useState<string | null>(null);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') closeInstallModal();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [closeInstallModal]);

  async function handleOneTapInstall() {
    setInstalling(true);
    setStatusNote(null);
    try {
      const outcome = await promptInstall();
      if (outcome === 'accepted') {
        setStatusNote('Installing MediaVault to your device…');
      } else if (outcome === 'dismissed') {
        setStatusNote('Install prompt dismissed. You can install anytime from this menu.');
      } else {
        setStatusNote(
          'Use your browser menu (⋮ → Install app / Add to Home screen) to install MediaVault.'
        );
      }
    } finally {
      setInstalling(false);
    }
  }

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 p-3 backdrop-blur-sm sm:p-4"
      onClick={closeInstallModal}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby="mv-install-title"
        className="relative max-h-[90dvh] w-full max-w-lg overflow-y-auto rounded-2xl border border-white/15 bg-slate-950/95 p-4 shadow-2xl backdrop-blur-2xl sm:rounded-3xl sm:p-6"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-start justify-between gap-4">
          <div className="flex items-center gap-3">
            <BrandLogo variant="vault" size="md" />
            <div>
              <h2 id="mv-install-title" className="text-lg font-semibold text-white">
                Install MediaVault Mobile App
              </h2>
              <p className="text-xs text-slate-400">
                Android &amp; iOS · Works offline with auto-sync
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={closeInstallModal}
            aria-label="Close mobile install dialog"
            className="rounded-lg p-1.5 text-slate-400 transition hover:bg-slate-800 hover:text-white"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        {/* Offline Capability Highlights */}
        <div className="mt-5 grid grid-cols-1 gap-2 min-[360px]:grid-cols-3">
          <div className="rounded-xl border border-white/10 bg-white/[0.03] p-2.5 text-center">
            <CloudUpload className="mx-auto h-4 w-4 text-indigo-300" />
            <p className="mt-1.5 text-[11px] font-medium text-slate-200">Offline Uploads</p>
            <p className="text-[10px] text-slate-400">Auto-syncs on signal</p>
          </div>
          <div className="rounded-xl border border-white/10 bg-white/[0.03] p-2.5 text-center">
            <WifiOff className="mx-auto h-4 w-4 text-sky-300" />
            <p className="mt-1.5 text-[11px] font-medium text-slate-200">Offline Viewing</p>
            <p className="text-[10px] text-slate-400">Pin photos &amp; videos</p>
          </div>
          <div className="rounded-xl border border-white/10 bg-white/[0.03] p-2.5 text-center">
            <KeyRound className="mx-auto h-4 w-4 text-emerald-300" />
            <p className="mt-1.5 text-[11px] font-medium text-slate-200">E2EE Passwords</p>
            <p className="text-[10px] text-slate-400">Zero-knowledge offline</p>
          </div>
        </div>

        {isInstalled ? (
          <div className="mt-5 flex items-center gap-3 rounded-2xl border border-emerald-500/30 bg-emerald-500/10 p-4 text-sm text-emerald-200">
            <CheckCircle2 className="h-5 w-5 shrink-0 text-emerald-400" />
            <div>
              <p className="font-medium text-emerald-100">MediaVault is installed on this device</p>
              <p className="mt-0.5 text-xs text-emerald-200/80">
                Sign in once online to enable full offline media uploads and offline Password Vault access.
              </p>
            </div>
          </div>
        ) : isIOS ? (
          <div className="mt-5 space-y-3 rounded-2xl border border-indigo-400/25 bg-indigo-500/[0.08] p-4">
            <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-indigo-200">
              <Smartphone className="h-4 w-4" />
              Install on iPhone / iPad (Safari)
            </div>
            <ol className="space-y-2.5 text-xs leading-relaxed text-slate-200">
              <li className="flex items-start gap-2.5">
                <span className="flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-indigo-500/30 font-semibold text-indigo-200">
                  1
                </span>
                <span>
                  Open this page in <strong>Safari</strong> and tap the{' '}
                  <span className="inline-flex items-center gap-1 rounded bg-white/10 px-1.5 py-0.5 font-medium text-white">
                    <Share className="h-3 w-3" /> Share
                  </span>{' '}
                  button in the bottom toolbar.
                </span>
              </li>
              <li className="flex items-start gap-2.5">
                <span className="flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-indigo-500/30 font-semibold text-indigo-200">
                  2
                </span>
                <span>
                  Scroll down and tap{' '}
                  <span className="inline-flex items-center gap-1 rounded bg-white/10 px-1.5 py-0.5 font-medium text-white">
                    <PlusSquare className="h-3 w-3" /> Add to Home Screen
                  </span>
                  , then tap <strong>Add</strong>.
                </span>
              </li>
              <li className="flex items-start gap-2.5">
                <span className="flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-indigo-500/30 font-semibold text-indigo-200">
                  3
                </span>
                <span>
                  Launch <strong>MediaVault</strong> from your Home Screen and sign in once online
                  so iOS caches your app shell for offline use.
                </span>
              </li>
            </ol>
          </div>
        ) : (
          <div className="mt-5 space-y-4">
            {canPromptInstall ? (
              <button
                type="button"
                disabled={installing}
                onClick={() => void handleOneTapInstall()}
                className="flex w-full items-center justify-center gap-2 rounded-xl bg-indigo-600 px-4 py-3 text-sm font-semibold text-white shadow-[0_10px_30px_rgba(99,102,241,0.35)] transition hover:bg-indigo-500 active:scale-[0.99] disabled:opacity-60"
              >
                <Download className="h-4 w-4" />
                {installing ? 'Opening Install Prompt…' : 'Install MediaVault App Now'}
              </button>
            ) : isMobile ? (
              <div className="rounded-2xl border border-indigo-400/25 bg-indigo-500/[0.08] p-4 text-xs leading-relaxed text-slate-200">
                <p className="font-semibold text-white">Install on Android (Chrome / Edge)</p>
                <p className="mt-1 text-slate-300">
                  Tap your browser menu (<strong>⋮</strong>) in the top-right corner and select{' '}
                  <strong>Install app</strong> or <strong>Add to Home screen</strong>.
                </p>
              </div>
            ) : null}

            {/* Desktop QR Code to open & install directly on phone */}
            {!isMobile && installUrl ? (
              <div className="flex flex-col items-center gap-3 rounded-2xl border border-white/10 bg-white/[0.03] p-5 text-center sm:flex-row sm:text-left">
                <LocalQrCode value={installUrl} size={132} label="Scan to install MediaVault on mobile" />
                <div className="space-y-1.5">
                  <p className="text-sm font-semibold text-white">Scan on your phone</p>
                  <p className="text-xs leading-relaxed text-slate-400">
                    Scan this QR code with your iPhone or Android camera to open MediaVault on
                    mobile, then tap <strong>Install App</strong> (Android) or{' '}
                    <strong>Share → Add to Home Screen</strong> (iOS).
                  </p>
                  <p className="truncate font-mono text-[11px] text-indigo-300">{installUrl}</p>
                </div>
              </div>
            ) : null}
          </div>
        )}

        {statusNote ? (
          <p className="mt-3 rounded-xl border border-slate-800 bg-slate-900/70 px-3.5 py-2 text-xs text-slate-300">
            {statusNote}
          </p>
        ) : null}

        <div className="mt-5 flex items-center gap-2 border-t border-white/10 pt-4 text-[11px] text-slate-400">
          <ShieldCheck className="h-4 w-4 shrink-0 text-emerald-400" />
          <span>
            Signing out immediately wipes all offline media caches, pending queues, and encrypted
            password snapshots from this device.
          </span>
        </div>
      </div>
    </div>
  );
}
