'use client';

import Image from 'next/image';
import Link from 'next/link';
import { useEffect, useRef, useState } from 'react';
import { signInWithPopup } from 'firebase/auth';
import {
  ArrowRight,
  CheckCircle2,
  CloudUpload,
  Database,
  EyeOff,
  FileWarning,
  Fingerprint,
  KeyRound,
  Lock,
  ShieldAlert,
  ShieldCheck,
  Smartphone,
  Sparkles,
} from 'lucide-react';
import { BrandLogo } from './BrandLogo';
import { usePwa } from './PwaProvider';
import {
  getFirebaseClientAuth,
  googleProvider,
  isFirebaseConfigured,
} from '@/lib/firebase-client';

type DemoTab = 'pipeline' | 'firewall' | 'delivery';
type SampleUploadId = 'photo' | 'video' | 'pdf';
type SampleInspectId = 'jpeg' | 'pdf' | 'spoof';
type DeliveryMode = 'inline' | 'attachment';

const GOOGLE_MARK = (
  <svg className="h-5 w-5 shrink-0" viewBox="0 0 24 24" aria-hidden="true">
    <path
      fill="#4285F4"
      d="M23.49 12.27c0-.79-.07-1.54-.19-2.27H12v4.51h6.47a5.53 5.53 0 0 1-2.4 3.63v3.02h3.88c2.27-2.09 3.54-5.17 3.54-8.89Z"
    />
    <path
      fill="#34A853"
      d="M12 24c3.24 0 5.95-1.07 7.94-2.91l-3.88-3.02c-1.07.72-2.45 1.15-4.06 1.15-3.12 0-5.77-2.11-6.72-4.95H1.28v3.11A12 12 0 0 0 12 24Z"
    />
    <path
      fill="#FBBC05"
      d="M5.28 14.27A7.2 7.2 0 0 1 4.9 12c0-.79.14-1.55.38-2.27V6.62H1.28A12 12 0 0 0 0 12c0 1.94.46 3.77 1.28 5.38l4-3.11Z"
    />
    <path
      fill="#EA4335"
      d="M12 4.78c1.76 0 3.34.61 4.58 1.8l3.44-3.44C17.95 1.19 15.24 0 12 0A12 12 0 0 0 1.28 6.62l4 3.11c.95-2.84 3.6-4.95 6.72-4.95Z"
    />
  </svg>
);

const DEMO_TABS: ReadonlyArray<{
  id: DemoTab;
  label: string;
  caption: string;
}> = [
  { id: 'pipeline', label: 'Direct R2 Pipeline', caption: 'Zero server buffering' },
  { id: 'firewall', label: 'Magic-Byte Firewall', caption: '4 KB binary scan' },
  { id: 'delivery', label: 'Zero-Leak Delivery', caption: 'Signed 10-min URLs' },
];

const UPLOAD_SAMPLES: Record<
  SampleUploadId,
  {
    name: string;
    originalSize: string;
    optimizedSize: string;
    savings: string;
    r2Key: string;
    stage1Note: string;
    stage3Note: string;
  }
> = {
  photo: {
    name: 'Studio_RAW.png',
    originalSize: '18.4 MB',
    optimizedSize: '2.9 MB',
    savings: '-84% client WebP',
    r2Key: 'users/uid_8f9a/e7b2...91c0',
    stage1Note: 'Compressed in browser before touching network',
    stage3Note: 'Verified PNG/WebP magic bytes · status → active',
  },
  video: {
    name: 'Aerial_4K.mp4',
    originalSize: '240 MB',
    optimizedSize: '240 MB',
    savings: 'Direct R2 stream',
    r2Key: 'users/uid_8f9a/a4c9...3e11',
    stage1Note: 'Bypasses 4.5 MB function limit via presigned PUT',
    stage3Note: 'Verified ISO BMFF ftyp box · status → active',
  },
  pdf: {
    name: 'Passport_Scan.pdf',
    originalSize: '4.2 MB',
    optimizedSize: '4.2 MB',
    savings: 'Attachment-locked',
    r2Key: 'users/uid_8f9a/71d0...8b04',
    stage1Note: 'Random UUID key hides client filename in R2',
    stage3Note: 'Verified %PDF-1.7 signature · download-only',
  },
};

const INSPECT_SAMPLES: Record<
  SampleInspectId,
  {
    filename: string;
    claimedMime: string;
    hexBytes: string;
    asciiPreview: string;
    verdict: 'verified' | 'attachment' | 'blocked';
    statusCode: string;
    summary: string;
    action: string;
  }
> = {
  jpeg: {
    filename: 'kyoto_night.jpg',
    claimedMime: 'image/jpeg',
    hexBytes: 'FF D8 FF E0 00 10 4A 46 49 46 00 01',
    asciiPreview: 'ÿØÿà..JFIF..',
    verdict: 'verified',
    statusCode: '200 ACTIVE',
    summary: 'Matches JPEG SOI + JFIF signature',
    action: 'Promoted to active · inline preview allowed with no-referrer',
  },
  pdf: {
    filename: 'deed_archive.pdf',
    claimedMime: 'application/pdf',
    hexBytes: '25 50 44 46 2D 31 2E 37 0A 31 20 30',
    asciiPreview: '%PDF-1.7.1 0',
    verdict: 'attachment',
    statusCode: '200 ATTACHMENT',
    summary: 'Valid PDF header · active script rendering disabled',
    action: 'Served exclusively with Content-Disposition: attachment + nosniff',
  },
  spoof: {
    filename: 'avatar.jpg',
    claimedMime: 'image/jpeg',
    hexBytes: '3C 73 76 67 20 6F 6E 6C 6F 61 64 3D',
    asciiPreview: '<svg onload=',
    verdict: 'blocked',
    statusCode: '422 BLOCKED',
    summary: 'Spoofed active SVG/XSS payload disguised as JPEG',
    action: 'Deleted from R2 immediately · reserved quota atomically refunded',
  },
};

const SECURITY_PILLS: ReadonlyArray<{
  label: string;
  detail: string;
  icon: typeof ShieldCheck;
}> = [
  { label: 'Google SSO + Revocation', detail: 'checkRevoked = true', icon: Fingerprint },
  { label: 'Owner-Scoped SQL', detail: 'BOLA-safe queries', icon: Database },
  { label: 'Upstash Rate Limit', detail: 'Distributed Redis', icon: KeyRound },
  { label: 'Private R2 Bucket', detail: 'Public access OFF', icon: EyeOff },
];

function mapFirebaseAuthError(err: unknown): string | null {
  const code =
    typeof err === 'object' && err !== null && 'code' in err
      ? String((err as { code?: unknown }).code)
      : '';

  if (code === 'auth/popup-closed-by-user' || code === 'auth/cancelled-popup-request') {
    return null;
  }
  if (code === 'auth/popup-blocked') {
    return 'Your browser blocked the Google sign-in window. Please allow popups for this site (or open in Safari/Chrome if using an iOS Home Screen app) and try again.';
  }
  if (code === 'auth/operation-not-supported-in-this-environment') {
    return 'Google sign-in popup is unavailable in this browser context. Please allow cookies/popups or sign in via Safari/Chrome.';
  }
  if (code === 'auth/unauthorized-domain') {
    return 'This domain is not yet authorized in Firebase Authentication settings.';
  }
  if (code === 'auth/network-request-failed') {
    return 'Network error while contacting Google sign-in. Check your connection and try again.';
  }
  return 'Google sign-in could not be completed. Please try again.';
}

export interface AuthGateProps {
  externalError?: string | null;
  onSignInStart?: () => void;
  onSignInCancel?: () => void;
}

export function AuthGate({
  externalError = null,
  onSignInStart,
  onSignInCancel,
}: AuthGateProps = {}) {
  const configured = isFirebaseConfigured();
  const { isInstalled, isOnline, openInstallModal } = usePwa();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState<DemoTab>('pipeline');
  const [uploadSample, setUploadSample] = useState<SampleUploadId>('photo');
  const [inspectSample, setInspectSample] = useState<SampleInspectId>('spoof');
  const [deliveryMode, setDeliveryMode] = useState<DeliveryMode>('attachment');

  // Cursor-tracking ambient spotlight via ref + rAF (zero React re-renders on pointermove)
  const containerRef = useRef<HTMLDivElement | null>(null);
  const rafRef = useRef<number | null>(null);

  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;

    const handlePointerMove = (e: PointerEvent) => {
      if (rafRef.current !== null) return;
      const { clientX, clientY } = e;
      rafRef.current = window.requestAnimationFrame(() => {
        el.style.setProperty('--spot-x', `${clientX}px`);
        el.style.setProperty('--spot-y', `${clientY}px`);
        rafRef.current = null;
      });
    };

    window.addEventListener('pointermove', handlePointerMove, { passive: true });
    return () => {
      window.removeEventListener('pointermove', handlePointerMove);
      if (rafRef.current !== null) {
        window.cancelAnimationFrame(rafRef.current);
      }
    };
  }, []);

  async function handleGoogleSignIn() {
    if (!configured || busy) return;
    setError(null);
    setBusy(true);
    onSignInStart?.();
    try {
      const auth = getFirebaseClientAuth();
      await signInWithPopup(auth, googleProvider);
    } catch (err) {
      onSignInCancel?.();
      const friendly = mapFirebaseAuthError(err);
      if (friendly) setError(friendly);
    } finally {
      setBusy(false);
    }
  }

  const displayedError = error ?? externalError;

  const currentUpload = UPLOAD_SAMPLES[uploadSample];
  const currentInspect = INSPECT_SAMPLES[inspectSample];

  return (
    <div
      ref={containerRef}
      style={
        {
          '--spot-x': '50vw',
          '--spot-y': '38vh',
        } as React.CSSProperties
      }
      className="relative isolate flex min-h-[100dvh] w-full max-w-full flex-col overflow-x-clip bg-[#06080f] text-slate-100"
    >
      {/* Full-bleed self-hosted dark luxury background cover (strictly img-src 'self') */}
      <div className="pointer-events-none fixed inset-0 -z-20 overflow-hidden">
        <Image
          src="/images/vault-cover.jpg"
          alt=""
          fill
          priority
          sizes="100vw"
          quality={90}
          className="vault-cover-motion object-cover object-center opacity-75"
        />
        {/* Layered editorial dark vignettes for AAA contrast */}
        <div className="absolute inset-0 bg-gradient-to-b from-[#06080f]/75 via-[#06080f]/45 to-[#06080f]/92" />
        <div className="absolute inset-0 bg-gradient-to-r from-[#06080f]/88 via-[#06080f]/35 to-[#06080f]/82" />
        {/* Hairline architectural grid */}
        <div className="vault-grid-pattern absolute inset-0 opacity-60" />
        {/* Interactive pointer-reactive spotlight */}
        <div
          className="absolute inset-0 transition-opacity duration-500"
          style={{
            background:
              'radial-gradient(580px circle at var(--spot-x) var(--spot-y), rgba(99, 102, 241, 0.16), rgba(56, 189, 248, 0.06) 38%, transparent 72%)',
          }}
        />
      </div>

      {/* Top Glass Header */}
      <header className="relative z-10 mx-auto flex w-full max-w-7xl items-center justify-between gap-2 px-4 py-4 sm:px-8 sm:py-5">
        <Link
          href="/"
          title="MediaVault Home"
          className="group flex min-w-0 items-center gap-2.5 rounded-xl p-1 -m-1 transition focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-indigo-500/60 sm:gap-3"
        >
          <BrandLogo variant="vault" size="md" />
          <div className="min-w-0">
            <div className="flex items-center gap-2">
              <span className="truncate text-base font-semibold tracking-tight text-white transition group-hover:text-indigo-200">
                MediaVault
              </span>
              <span className="hidden rounded-full border border-emerald-400/25 bg-emerald-500/10 px-2 py-0.5 text-[10px] font-medium text-emerald-300 sm:inline-flex sm:items-center sm:gap-1">
                <span className="vault-status-pulse h-1.5 w-1.5 rounded-full bg-emerald-400" />
                Zero-Public R2
              </span>
            </div>
            <p className="hidden truncate text-[11px] text-slate-400 min-[390px]:block">
              Private Cloud Media &amp; File Vault
            </p>
          </div>
        </Link>

        <div className="flex shrink-0 items-center gap-2 sm:gap-2.5">
          {!isInstalled ? (
            <button
              type="button"
              onClick={openInstallModal}
              className="inline-flex shrink-0 items-center gap-1.5 rounded-full border border-indigo-400/30 bg-indigo-500/15 px-3 py-2 text-xs font-medium text-indigo-100 backdrop-blur-md transition hover:border-indigo-300/50 hover:bg-indigo-500/25 active:scale-[0.98] sm:px-3.5"
            >
              <Smartphone className="h-3.5 w-3.5 shrink-0 text-indigo-300" />
              <span className="hidden sm:inline">Get Mobile App</span>
              <span className="sm:hidden">App</span>
            </button>
          ) : null}
          <span className="hidden items-center gap-1.5 rounded-full border border-white/10 bg-white/[0.04] px-3 py-1.5 text-xs text-slate-300 backdrop-blur-md lg:inline-flex">
            <ShieldCheck className="h-3.5 w-3.5 text-indigo-400" />
            Hardened with system-security-master
          </span>
          {configured ? (
            <button
              type="button"
              disabled={busy || !isOnline}
              onClick={() => void handleGoogleSignIn()}
              className="inline-flex shrink-0 items-center gap-1.5 rounded-full border border-white/15 bg-white/10 px-3.5 py-2 text-xs font-medium text-white backdrop-blur-md transition hover:border-white/25 hover:bg-white/15 active:scale-[0.98] disabled:opacity-50 sm:gap-2 sm:px-4"
            >
              <span>Sign in</span>
              <ArrowRight className="h-3.5 w-3.5 shrink-0" />
            </button>
          ) : null}
        </div>
      </header>

      {/* Main Split Interactive Hero */}
      <main className="relative z-10 mx-auto flex w-full max-w-7xl flex-1 items-center px-4 py-6 sm:px-8 sm:py-8 lg:py-12">
        <div className="grid w-full min-w-0 items-center gap-8 lg:grid-cols-12 lg:gap-12">
          {/* Left Column: Editorial Headline + Interactive Security Pipeline Explorer */}
          <section className="min-w-0 space-y-6 sm:space-y-7 lg:col-span-7">
            <div className="space-y-4">
              <div className="inline-flex items-center gap-2 rounded-full border border-indigo-400/25 bg-indigo-500/10 px-3.5 py-1.5 text-xs font-medium text-indigo-200 backdrop-blur-md">
                <Sparkles className="h-3.5 w-3.5 text-indigo-300" />
                <span>Built for millions of private photos, 4K clips &amp; documents</span>
              </div>

              <h1 className="max-w-2xl text-4xl font-semibold leading-[1.08] tracking-tight text-white sm:text-5xl lg:text-[3.5rem]">
                Your private media,{' '}
                <span className="bg-gradient-to-r from-indigo-300 via-sky-200 to-indigo-200 bg-clip-text text-transparent">
                  locked down to the byte.
                </span>
              </h1>

              <p className="max-w-xl text-sm leading-relaxed text-slate-300/90 sm:text-base">
                Direct browser-to-R2 uploads, magic-byte payload verification, instant archive, and
                30-day Trash retention—strictly isolated per Google identity with zero public links.
              </p>
            </div>

            {/* Interactive Architecture Explorer Card */}
            <div className="rounded-2xl border border-white/10 bg-slate-950/60 p-4 shadow-[0_20px_70px_rgba(0,0,0,0.55)] backdrop-blur-xl sm:p-5">
              {/* Interactive Tab Switcher */}
              <div
                role="tablist"
                aria-label="Interactive security architecture explorer"
                className="grid grid-cols-1 gap-2 sm:grid-cols-3"
              >
                {DEMO_TABS.map((tab) => {
                  const selected = activeTab === tab.id;
                  return (
                    <button
                      key={tab.id}
                      role="tab"
                      type="button"
                      aria-selected={selected}
                      onClick={() => setActiveTab(tab.id)}
                      className={`group rounded-xl border px-3.5 py-2.5 text-left transition ${
                        selected
                          ? 'border-indigo-400/45 bg-indigo-500/15 text-white shadow-[0_0_24px_rgba(99,102,241,0.18)]'
                          : 'border-white/5 bg-white/[0.02] text-slate-400 hover:border-white/15 hover:bg-white/[0.05] hover:text-slate-200'
                      }`}
                    >
                      <div className="text-xs font-semibold">{tab.label}</div>
                      <div className="mt-0.5 text-[11px] text-slate-400 group-hover:text-slate-300">
                        {tab.caption}
                      </div>
                    </button>
                  );
                })}
              </div>

              {/* Interactive Panel Content */}
              <div className="mt-4 rounded-xl border border-white/[0.07] bg-[#070a12]/85 p-4">
                {activeTab === 'pipeline' ? (
                  <div className="space-y-4">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="text-[11px] font-medium uppercase tracking-wider text-slate-400">
                        Try a file payload
                      </span>
                      <div className="flex flex-wrap gap-1.5">
                        {(
                          [
                            { id: 'photo', label: 'RAW Photo' },
                            { id: 'video', label: '4K Video' },
                            { id: 'pdf', label: 'Private PDF' },
                          ] as const
                        ).map((sample) => (
                          <button
                            key={sample.id}
                            type="button"
                            onClick={() => setUploadSample(sample.id)}
                            className={`rounded-lg px-2.5 py-1 text-xs font-medium transition ${
                              uploadSample === sample.id
                                ? 'bg-white text-slate-950'
                                : 'border border-white/10 bg-white/[0.04] text-slate-300 hover:bg-white/10'
                            }`}
                          >
                            {sample.label}
                          </button>
                        ))}
                      </div>
                    </div>

                    <div className="grid gap-2.5 sm:grid-cols-3">
                      <div className="rounded-lg border border-white/10 bg-white/[0.03] p-3">
                        <div className="flex items-center justify-between text-[11px] text-indigo-300">
                          <span className="font-semibold">1. Client Prep</span>
                          <CloudUpload className="h-3.5 w-3.5" />
                        </div>
                        <p className="mt-1.5 truncate font-mono text-xs text-white">
                          {currentUpload.name}
                        </p>
                        <p className="mt-1 text-[11px] text-emerald-300">{currentUpload.savings}</p>
                        <p className="mt-1 text-[11px] leading-snug text-slate-400">
                          {currentUpload.stage1Note}
                        </p>
                      </div>

                      <div className="rounded-lg border border-white/10 bg-white/[0.03] p-3">
                        <div className="flex items-center justify-between text-[11px] text-sky-300">
                          <span className="font-semibold">2. Presigned PUT</span>
                          <Lock className="h-3.5 w-3.5" />
                        </div>
                        <p className="mt-1.5 truncate font-mono text-xs text-white">
                          {currentUpload.r2Key}
                        </p>
                        <p className="mt-1 text-[11px] text-sky-300">
                          {currentUpload.originalSize} → {currentUpload.optimizedSize}
                        </p>
                        <p className="mt-1 text-[11px] leading-snug text-slate-400">
                          300s TTL · Content-Length pinned
                        </p>
                      </div>

                      <div className="rounded-lg border border-emerald-400/20 bg-emerald-500/[0.06] p-3">
                        <div className="flex items-center justify-between text-[11px] text-emerald-300">
                          <span className="font-semibold">3. Verified Active</span>
                          <CheckCircle2 className="h-3.5 w-3.5" />
                        </div>
                        <p className="mt-1.5 font-mono text-xs text-emerald-200">
                          pending → active
                        </p>
                        <p className="mt-1 text-[11px] leading-snug text-slate-300">
                          {currentUpload.stage3Note}
                        </p>
                      </div>
                    </div>
                  </div>
                ) : activeTab === 'firewall' ? (
                  <div className="space-y-4">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="text-[11px] font-medium uppercase tracking-wider text-slate-400">
                        Test magic-byte inspection
                      </span>
                      <div className="flex flex-wrap gap-1.5">
                        {(
                          [
                            { id: 'spoof', label: 'Spoofed SVG-as-JPG' },
                            { id: 'jpeg', label: 'Real JPEG' },
                            { id: 'pdf', label: 'Real PDF' },
                          ] as const
                        ).map((sample) => (
                          <button
                            key={sample.id}
                            type="button"
                            onClick={() => setInspectSample(sample.id)}
                            className={`rounded-lg px-2.5 py-1 text-xs font-medium transition ${
                              inspectSample === sample.id
                                ? sample.id === 'spoof'
                                  ? 'bg-rose-500 text-white'
                                  : 'bg-white text-slate-950'
                                : 'border border-white/10 bg-white/[0.04] text-slate-300 hover:bg-white/10'
                            }`}
                          >
                            {sample.label}
                          </button>
                        ))}
                      </div>
                    </div>

                    <div className="rounded-lg border border-white/10 bg-black/40 p-3.5 font-mono text-xs">
                      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-white/10 pb-2.5">
                        <div className="flex items-center gap-2">
                          {currentInspect.verdict === 'blocked' ? (
                            <ShieldAlert className="h-4 w-4 text-rose-400" />
                          ) : currentInspect.verdict === 'attachment' ? (
                            <FileWarning className="h-4 w-4 text-sky-400" />
                          ) : (
                            <CheckCircle2 className="h-4 w-4 text-emerald-400" />
                          )}
                          <span className="text-white">{currentInspect.filename}</span>
                          <span className="text-slate-500">
                            claimed: {currentInspect.claimedMime}
                          </span>
                        </div>
                        <span
                          className={`rounded-md px-2 py-0.5 text-[11px] font-semibold ${
                            currentInspect.verdict === 'blocked'
                              ? 'bg-rose-500/20 text-rose-300 ring-1 ring-rose-500/40'
                              : currentInspect.verdict === 'attachment'
                                ? 'bg-sky-500/20 text-sky-200 ring-1 ring-sky-500/40'
                                : 'bg-emerald-500/20 text-emerald-200 ring-1 ring-emerald-500/40'
                          }`}
                        >
                          {currentInspect.statusCode}
                        </span>
                      </div>

                      <div className="mt-2.5 grid gap-2 text-[11px] sm:grid-cols-2">
                        <div>
                          <span className="text-slate-500">HEAD BYTES (HEX)</span>
                          <p className="mt-0.5 text-indigo-200">{currentInspect.hexBytes}</p>
                        </div>
                        <div>
                          <span className="text-slate-500">DECODED PREFIX</span>
                          <p className="mt-0.5 text-slate-200">{currentInspect.asciiPreview}</p>
                        </div>
                      </div>

                      <div className="mt-3 border-t border-white/10 pt-2.5 font-sans text-xs">
                        <p className="font-medium text-white">{currentInspect.summary}</p>
                        <p className="mt-0.5 text-slate-400">{currentInspect.action}</p>
                      </div>
                    </div>
                  </div>
                ) : (
                  <div className="space-y-4">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="text-[11px] font-medium uppercase tracking-wider text-slate-400">
                        Inspect response boundary headers
                      </span>
                      <div className="flex gap-1.5">
                        <button
                          type="button"
                          onClick={() => setDeliveryMode('inline')}
                          className={`rounded-lg px-2.5 py-1 text-xs font-medium transition ${
                            deliveryMode === 'inline'
                              ? 'bg-white text-slate-950'
                              : 'border border-white/10 bg-white/[0.04] text-slate-300 hover:bg-white/10'
                          }`}
                        >
                          Image / Video
                        </button>
                        <button
                          type="button"
                          onClick={() => setDeliveryMode('attachment')}
                          className={`rounded-lg px-2.5 py-1 text-xs font-medium transition ${
                            deliveryMode === 'attachment'
                              ? 'bg-white text-slate-950'
                              : 'border border-white/10 bg-white/[0.04] text-slate-300 hover:bg-white/10'
                          }`}
                        >
                          PDF / Archive
                        </button>
                      </div>
                    </div>

                    <div className="space-y-1.5 rounded-lg border border-white/10 bg-black/40 p-3.5 font-mono text-[11px]">
                      <div className="flex flex-wrap justify-between gap-x-3 gap-y-0.5">
                        <span className="text-slate-500">Content-Disposition</span>
                        <span
                          className={`break-all text-right ${
                            deliveryMode === 'attachment' ? 'text-amber-300' : 'text-emerald-300'
                          }`}
                        >
                          {deliveryMode === 'attachment'
                            ? 'attachment; filename="sanitized.pdf"'
                            : 'inline; filename="photo.webp"'}
                        </span>
                      </div>
                      <div className="flex flex-wrap justify-between gap-x-3 gap-y-0.5">
                        <span className="text-slate-500">X-Content-Type-Options</span>
                        <span className="text-indigo-200">nosniff</span>
                      </div>
                      <div className="flex flex-wrap justify-between gap-x-3 gap-y-0.5">
                        <span className="text-slate-500">Referrer-Policy</span>
                        <span className="text-indigo-200">no-referrer</span>
                      </div>
                      <div className="flex flex-wrap justify-between gap-x-3 gap-y-0.5">
                        <span className="text-slate-500">Cache-Control (/api/*)</span>
                        <span className="text-indigo-200">private, no-store, max-age=0</span>
                      </div>
                      <div className="flex flex-wrap justify-between gap-x-3 gap-y-0.5">
                        <span className="text-slate-500">Signed R2 URL Expiry</span>
                        <span className="text-sky-300">600s · owner-verified only</span>
                      </div>
                    </div>
                  </div>
                )}
              </div>
            </div>
          </section>

          {/* Right Column: Elevated Frosted-Glass Google-Only Sign-In Vault Card */}
          <section className="min-w-0 lg:col-span-5">
            <div className="relative overflow-hidden rounded-3xl border border-white/15 bg-slate-950/65 p-5 shadow-[0_28px_90px_rgba(0,0,0,0.72)] backdrop-blur-2xl sm:p-8">
              {/* Subtle top specular rim highlight */}
              <div className="pointer-events-none absolute inset-x-8 top-0 h-px bg-gradient-to-r from-transparent via-indigo-400/70 to-transparent" />

              <div className="flex items-center justify-between">
                <div className="flex h-12 w-12 items-center justify-center rounded-2xl border border-indigo-400/30 bg-gradient-to-br from-indigo-500/25 to-sky-500/10 text-indigo-300 shadow-[0_0_32px_rgba(99,102,241,0.3)]">
                  <Lock className="h-5 w-5" />
                </div>
                <span className="rounded-full border border-white/10 bg-white/[0.05] px-3 py-1 font-mono text-[11px] text-slate-300">
                  Google SSO Only
                </span>
              </div>

              <div className="mt-6 space-y-2">
                <h2 className="text-2xl font-semibold tracking-tight text-white">
                  Unlock your vault
                </h2>
                <p className="text-sm leading-relaxed text-slate-400">
                  Passwordless access verified by Firebase Admin revocation checks. Your files are
                  strictly scoped to your Google identity.
                </p>
              </div>

              {!configured ? (
                <div className="mt-6 rounded-xl border border-amber-500/30 bg-amber-500/10 p-4 text-sm text-amber-200">
                  <p className="font-medium text-amber-100">Firebase Auth is not configured yet</p>
                  <p className="mt-1 text-xs leading-relaxed text-amber-200/80">
                    Copy <code className="rounded bg-black/40 px-1 py-0.5">.env.example</code> to{' '}
                    <code className="rounded bg-black/40 px-1 py-0.5">.env.local</code>, add your
                    Firebase, Neon PostgreSQL, and Cloudflare R2 credentials, then restart{' '}
                    <code className="rounded bg-black/40 px-1 py-0.5">npm run dev</code>.
                  </p>
                </div>
              ) : (
                <div className="mt-7 space-y-4">
                  <button
                    type="button"
                    disabled={busy || !isOnline}
                    onClick={() => void handleGoogleSignIn()}
                    className="group relative flex w-full items-center justify-center gap-3 rounded-xl bg-white px-5 py-3.5 text-sm font-semibold text-slate-950 shadow-[0_12px_36px_rgba(255,255,255,0.16)] transition hover:bg-slate-100 hover:shadow-[0_14px_42px_rgba(99,102,241,0.32)] active:scale-[0.99] disabled:cursor-not-allowed disabled:opacity-60"
                  >
                    {busy ? (
                      <span className="h-4 w-4 animate-spin rounded-full border-2 border-slate-400 border-t-slate-950" />
                    ) : (
                      GOOGLE_MARK
                    )}
                    <span>
                      {!isOnline
                        ? 'Connect to internet for first-time sign-in'
                        : busy
                          ? 'Opening Google Sign-In…'
                          : 'Continue with Google'}
                    </span>
                    {!busy && isOnline ? (
                      <ArrowRight className="h-4 w-4 text-slate-500 transition-transform group-hover:translate-x-0.5 group-hover:text-slate-950" />
                    ) : null}
                  </button>

                  {!isInstalled ? (
                    <button
                      type="button"
                      onClick={openInstallModal}
                      className="flex w-full items-center justify-center gap-2 rounded-xl border border-indigo-400/25 bg-indigo-500/10 px-4 py-2.5 text-xs font-medium text-indigo-200 transition hover:border-indigo-300/45 hover:bg-indigo-500/20"
                    >
                      <Smartphone className="h-4 w-4 text-indigo-300" />
                      Install Mobile App (Android &amp; iOS · Works Offline)
                    </button>
                  ) : null}

                  {displayedError ? (
                    <div
                      role="alert"
                      className="rounded-xl border border-rose-500/35 bg-rose-500/10 px-3.5 py-2.5 text-xs leading-relaxed text-rose-200"
                    >
                      {displayedError}
                    </div>
                  ) : null}

                  <p className="text-center text-[11px] text-slate-400">
                    No passwords stored · Bearer-token API auth (CSRF-safe)
                  </p>
                </div>
              )}

              {/* Active Security Spec Grid */}
              <div className="mt-7 grid grid-cols-1 gap-2.5 border-t border-white/10 pt-6 min-[360px]:grid-cols-2">
                {SECURITY_PILLS.map(({ label, detail, icon: Icon }) => (
                  <div
                    key={label}
                    className="rounded-xl border border-white/[0.07] bg-white/[0.03] p-3 transition hover:border-indigo-400/30 hover:bg-white/[0.05]"
                  >
                    <Icon className="h-4 w-4 text-indigo-300" />
                    <p className="mt-2 text-xs font-medium text-slate-200">{label}</p>
                    <p className="mt-0.5 font-mono text-[10px] text-slate-400">{detail}</p>
                  </div>
                ))}
              </div>
            </div>
          </section>
        </div>
      </main>

      {/* Subtle Footer */}
      <footer className="relative z-10 mx-auto flex w-full max-w-7xl flex-wrap items-center justify-between gap-3 px-6 py-5 text-[11px] text-slate-500 sm:px-8">
        <span>MediaVault · Private per-user storage on Cloudflare R2 &amp; Neon PostgreSQL</span>
        <span className="flex items-center gap-1.5 text-slate-400">
          <ShieldCheck className="h-3.5 w-3.5 text-emerald-400" />
          Strict CSP · No-Referrer · Distributed Redis Rate Limiting
        </span>
      </footer>
    </div>
  );
}
