'use client';

import dynamic from 'next/dynamic';
import Image from 'next/image';
import Link from 'next/link';
import { useEffect, useRef, useState } from 'react';
import {
  GoogleAuthProvider,
  onAuthStateChanged,
  signInWithPopup,
  type User,
} from 'firebase/auth';
import {
  ArrowRight,
  Ban,
  CheckCircle2,
  DollarSign,
  EyeOff,
  KeyRound,
  LogOut,
  RefreshCw,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
} from 'lucide-react';
import { verifyAdminSession } from '@/lib/api-client';
import { BILLING_CONSTANTS } from '@/lib/billing';
import { getFirebaseClientAuth, isFirebaseConfigured } from '@/lib/firebase-client';
import { wipeAllOfflineData } from '@/lib/offline-db';
import { publishOfflineBroadcast, signOutAndWipeAll } from '@/lib/offline-session';
import { BrandLogo } from './BrandLogo';

// Code-split AdminConsole so unauthorized visitors never download admin dashboard JS
const AdminConsole = dynamic(
  () => import('./AdminConsole').then((mod) => mod.AdminConsole),
  {
    ssr: false,
    loading: () => (
      <div className="mx-auto max-w-6xl py-20 text-center text-sm text-slate-400">
        Loading Admin &amp; Billing Console…
      </div>
    ),
  }
);

// Always force Google account chooser on /admin (never silently reuse a browser profile)
const adminGoogleProvider = new GoogleAuthProvider();
adminGoogleProvider.setCustomParameters({ prompt: 'select_account' });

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

type RoleState = 'idle' | 'checking' | 'admin' | 'denied' | 'error';
type AdminPreviewTab = 'rbac' | 'costs' | 'privacy';
type RbacActor = 'admin' | 'regular' | 'locked';
type PrivacyScope = 'allowed' | 'blocked';

const ADMIN_PREVIEW_TABS: ReadonlyArray<{
  id: AdminPreviewTab;
  label: string;
  caption: string;
}> = [
  { id: 'rbac', label: 'RBAC Gate', caption: 'Live auth & lockout' },
  { id: 'costs', label: 'Cost Thresholds', caption: 'Free-tier estimator' },
  { id: 'privacy', label: 'Privacy Boundary', caption: 'Zero file exposure' },
];

const RBAC_SCENARIOS: Record<
  RbacActor,
  {
    label: string;
    tokenState: string;
    httpStatus: string;
    tone: 'emerald' | 'rose' | 'amber';
    outcome: string;
    detail: string;
    steps: ReadonlyArray<{ name: string; pass: boolean }>;
  }
> = {
  admin: {
    label: 'Authorized Admin',
    tokenState: 'RS256 verified · email_verified=true · ADMIN_EMAILS match',
    httpStatus: '200 VERIFIED',
    tone: 'emerald',
    outcome: 'Admin Console dynamically mounted',
    detail: 'Server grants /api/admin/* access with Cache-Control: private, no-store.',
    steps: [
      { name: 'IP Pre-Auth Limit', pass: true },
      { name: 'Token Revocation Check', pass: true },
      { name: 'Server Allowlist / Claim', pass: true },
      { name: 'Dynamic Console Load', pass: true },
    ],
  },
  regular: {
    label: 'Unauthorized User',
    tokenState: 'Valid Google token · NOT in server ADMIN_EMAILS allowlist',
    httpStatus: '403 FORBIDDEN',
    tone: 'rose',
    outcome: 'Rejected & immediately signed out of /admin',
    detail: 'Audit warning logged · AdminConsole JS chunk never downloaded.',
    steps: [
      { name: 'IP Pre-Auth Limit', pass: true },
      { name: 'Token Revocation Check', pass: true },
      { name: 'Server Allowlist / Claim', pass: false },
      { name: 'Dynamic Console Load', pass: false },
    ],
  },
  locked: {
    label: '11th Denied Probe',
    tokenState: 'Repeated unauthorized admin probes within 15-minute window',
    httpStatus: '429 LOCKED (15m)',
    tone: 'amber',
    outcome: 'Upstash Redis distributed lockout enforced',
    detail: 'Blocked for 900 seconds across all serverless regions with Retry-After.',
    steps: [
      { name: 'IP Pre-Auth Limit', pass: true },
      { name: 'Token Revocation Check', pass: true },
      { name: '10/15m Abuse Guard', pass: false },
      { name: 'Dynamic Console Load', pass: false },
    ],
  },
};

const ADMIN_SECURITY_PILLS: ReadonlyArray<{
  label: string;
  detail: string;
  icon: typeof ShieldCheck;
}> = [
  { label: 'Single-Admin Allowlist', detail: 'Server env Secret', icon: KeyRound },
  { label: 'Auto Sign-Out on 403', detail: 'Zero lingering sessions', icon: Ban },
  { label: '15-Min Redis Lockout', detail: '10 denied attempts', icon: ShieldAlert },
  { label: 'Zero-File Privacy', detail: 'Aggregates only', icon: EyeOff },
];

export function AdminPortalPage() {
  const configured = isFirebaseConfigured();
  const [user, setUser] = useState<User | null>(null);
  const [authReady, setAuthReady] = useState(!configured);
  const [roleState, setRoleState] = useState<RoleState>('idle');
  const [roleError, setRoleError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [signInError, setSignInError] = useState<string | null>(null);
  const [retryTick, setRetryTick] = useState(0);

  // Interactive landing simulator state (strictly static specs — zero real data before auth)
  const [previewTab, setPreviewTab] = useState<AdminPreviewTab>('rbac');
  const [rbacActor, setRbacActor] = useState<RbacActor>('regular');
  const [simStorageGb, setSimStorageGb] = useState(25);
  const [privacyScope, setPrivacyScope] = useState<PrivacyScope>('blocked');

  // Tracks explicit sign-in attempts initiated on /admin so unauthorized accounts are immediately signed out
  const adminSignInAttemptRef = useRef(false);

  // Cursor-tracking emerald spotlight via ref + rAF (zero React re-renders on pointermove)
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

  useEffect(() => {
    if (!configured) return;
    const auth = getFirebaseClientAuth();
    const unsub = onAuthStateChanged(auth, (u) => {
      setUser(u);
      setAuthReady(true);
      if (!u) {
        setRoleState('idle');
        setRoleError(null);
      } else {
        setRoleState('checking');
        setRoleError(null);
      }
    });
    return () => unsub();
  }, [configured]);

  useEffect(() => {
    if (!user) return;
    let cancelled = false;
    const initiatedOnAdmin = adminSignInAttemptRef.current;

    verifyAdminSession(user, initiatedOnAdmin)
      .then(async (res) => {
        if (cancelled) return;
        adminSignInAttemptRef.current = false;

        if (res.ok) {
          // Ensure no lingering standard-user offline data or open user tabs coexist with an Admin session
          publishOfflineBroadcast({ type: 'LOCK_AND_WIPE' });
          await wipeAllOfflineData();
          if (cancelled) return;
          setRoleState('admin');
          setSignInError(null);
          return;
        }

        // If an unauthorized user attempted to sign in directly on /admin, sign them out immediately
        if (initiatedOnAdmin && (res.status === 403 || res.status === 401 || res.status === 429)) {
          setSignInError(
            res.status === 429
              ? res.message
              : 'Access denied: That Google account is not authorized for the Admin Portal and has been signed out.'
          );
          await signOutAndWipeAll().catch(() => {
            if (!cancelled) setRoleState('denied');
          });
          return;
        }

        if (res.status === 403 || res.status === 429) {
          setRoleError(res.message);
          setRoleState('denied');
        } else {
          setRoleError(res.message);
          setRoleState('error');
        }
      })
      .catch(() => {
        if (cancelled) return;
        adminSignInAttemptRef.current = false;
        setRoleError('Could not reach the server to verify administrator privileges.');
        setRoleState('error');
      });

    return () => {
      cancelled = true;
    };
  }, [user, retryTick]);

  async function handleAdminGoogleSignIn() {
    if (!configured || busy) return;
    setSignInError(null);
    setBusy(true);
    adminSignInAttemptRef.current = true;
    try {
      const auth = getFirebaseClientAuth();
      await signInWithPopup(auth, adminGoogleProvider);
    } catch (err: unknown) {
      adminSignInAttemptRef.current = false;
      const code =
        typeof err === 'object' && err !== null && 'code' in err
          ? String((err as { code?: unknown }).code)
          : '';
      if (code === 'auth/popup-blocked') {
        setSignInError('Your browser blocked the Google sign-in popup. Allow popups and try again.');
      } else if (code !== 'auth/popup-closed-by-user' && code !== 'auth/cancelled-popup-request') {
        setSignInError('Google sign-in could not be completed. Please try again.');
      }
    } finally {
      setBusy(false);
    }
  }

  async function handleSwitchAccount() {
    if (!configured || busy) return;
    setSignInError(null);
    setBusy(true);
    adminSignInAttemptRef.current = true;
    try {
      const auth = getFirebaseClientAuth();
      await signOutAndWipeAll();
      await signInWithPopup(auth, adminGoogleProvider);
    } catch (err: unknown) {
      adminSignInAttemptRef.current = false;
      const code =
        typeof err === 'object' && err !== null && 'code' in err
          ? String((err as { code?: unknown }).code)
          : '';
      if (code === 'auth/popup-blocked') {
        setSignInError('Your browser blocked the Google sign-in popup. Allow popups and try again.');
      } else if (code !== 'auth/popup-closed-by-user' && code !== 'auth/cancelled-popup-request') {
        setSignInError('Google sign-in could not be completed. Please try again.');
      }
    } finally {
      setBusy(false);
    }
  }

  if (!authReady || (user && roleState === 'checking')) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-[#04080c] text-sm text-slate-400">
        {user ? 'Verifying administrator privileges…' : 'Loading Admin Portal…'}
      </div>
    );
  }

  // Signed out -> Interactive Emerald-Obsidian Admin Command Landing Page
  if (!user) {
    const scenario = RBAC_SCENARIOS[rbacActor];
    const simBillableGb = Math.max(0, simStorageGb - BILLING_CONSTANTS.R2_FREE_STORAGE_GB);
    const simR2Monthly = simBillableGb * BILLING_CONSTANTS.R2_STORAGE_RATE_PER_GB;

    return (
      <div
        ref={containerRef}
        style={
          {
            '--spot-x': '50vw',
            '--spot-y': '36vh',
          } as React.CSSProperties
        }
        className="relative isolate flex min-h-screen flex-col overflow-hidden bg-[#04080c] text-slate-100"
      >
        {/* Full-bleed self-hosted cover artwork graded in emerald-obsidian (img-src 'self') */}
        <div className="pointer-events-none fixed inset-0 -z-20 overflow-hidden">
          <Image
            src="/images/vault-cover.jpg"
            alt=""
            fill
            priority
            sizes="100vw"
            quality={90}
            className="vault-cover-motion object-cover object-center opacity-60 saturate-75"
          />
          <div className="absolute inset-0 bg-gradient-to-b from-[#04080c]/80 via-[#061217]/55 to-[#04080c]/95" />
          <div className="absolute inset-0 bg-gradient-to-r from-[#04080c]/90 via-emerald-950/20 to-[#04080c]/88" />
          <div className="vault-grid-pattern absolute inset-0 opacity-60" />
          {/* Interactive cursor-tracking emerald/teal spotlight */}
          <div
            className="absolute inset-0 transition-opacity duration-500"
            style={{
              background:
                'radial-gradient(580px circle at var(--spot-x) var(--spot-y), rgba(16, 185, 129, 0.16), rgba(56, 189, 248, 0.06) 40%, transparent 72%)',
            }}
          />
        </div>

        {/* Top Header */}
        <header className="relative z-10 mx-auto flex w-full max-w-7xl items-center justify-between px-6 py-5 sm:px-8">
          <Link
            href="/admin"
            title="MediaVault Admin Home"
            className="group flex items-center gap-3 rounded-xl p-1 -m-1 transition focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500/60"
          >
            <BrandLogo variant="admin" size="md" />
            <div>
              <div className="flex items-center gap-2">
                <span className="text-base font-semibold tracking-tight text-white transition group-hover:text-emerald-200">
                  MediaVault Admin
                </span>
                <span className="hidden rounded-full border border-emerald-400/30 bg-emerald-500/10 px-2 py-0.5 font-mono text-[10px] font-medium text-emerald-300 sm:inline-flex sm:items-center sm:gap-1">
                  <span className="vault-status-pulse h-1.5 w-1.5 rounded-full bg-emerald-400" />
                  /admin · noindex
                </span>
              </div>
              <p className="text-[11px] text-slate-400">
                Operations, User Quotas &amp; Developer Billing Portal
              </p>
            </div>
          </Link>

          <div className="flex items-center gap-3">
            {configured ? (
              <button
                type="button"
                disabled={busy}
                onClick={() => void handleAdminGoogleSignIn()}
                className="inline-flex items-center gap-2 rounded-full border border-emerald-400/35 bg-emerald-500/15 px-4 py-1.5 text-xs font-medium text-emerald-200 backdrop-blur-md transition hover:bg-emerald-500/25 active:scale-[0.98] disabled:opacity-50"
              >
                <span>Admin Sign-In</span>
                <ArrowRight className="h-3.5 w-3.5" />
              </button>
            ) : null}
          </div>
        </header>

        {/* Main Split Interactive Hero */}
        <main className="relative z-10 mx-auto flex w-full max-w-7xl flex-1 items-center px-6 py-8 sm:px-8 lg:py-12">
          <div className="grid w-full items-center gap-10 lg:grid-cols-12 lg:gap-12">
            {/* Left Column: Command-Center Headline + Interactive 3-Tab Governance Explorer */}
            <section className="space-y-7 lg:col-span-7">
              <div className="space-y-4">
                <div className="inline-flex items-center gap-2 rounded-full border border-emerald-400/25 bg-emerald-500/10 px-3.5 py-1.5 text-xs font-medium text-emerald-200 backdrop-blur-md">
                  <Sparkles className="h-3.5 w-3.5 text-emerald-300" />
                  <span>Restricted Operations Surface · Server-Verified RBAC</span>
                </div>

                <h1 className="max-w-2xl text-4xl font-semibold leading-[1.08] tracking-tight text-white sm:text-5xl lg:text-[3.4rem]">
                  Control quotas &amp; costs,{' '}
                  <span className="bg-gradient-to-r from-emerald-300 via-teal-200 to-sky-200 bg-clip-text text-transparent">
                    never user privacy.
                  </span>
                </h1>

                <p className="max-w-xl text-sm leading-relaxed text-slate-300/90 sm:text-base">
                  Monitor free-tier limits across Cloudflare R2, Neon, Firebase, Upstash, and
                  Vercel, adjust per-user storage caps, and revoke abusive accounts—while private
                  media stays mathematically off-limits.
                </p>
              </div>

              {/* Interactive Admin Architecture Simulator Card */}
              <div className="rounded-2xl border border-white/10 bg-slate-950/65 p-4 shadow-[0_20px_70px_rgba(0,0,0,0.58)] backdrop-blur-xl sm:p-5">
                <div
                  role="tablist"
                  aria-label="Interactive admin security and billing explorer"
                  className="grid grid-cols-1 gap-2 sm:grid-cols-3"
                >
                  {ADMIN_PREVIEW_TABS.map((t) => {
                    const selected = previewTab === t.id;
                    return (
                      <button
                        key={t.id}
                        role="tab"
                        type="button"
                        aria-selected={selected}
                        onClick={() => setPreviewTab(t.id)}
                        className={`group rounded-xl border px-3.5 py-2.5 text-left transition ${
                          selected
                            ? 'border-emerald-400/45 bg-emerald-500/15 text-white shadow-[0_0_24px_rgba(16,185,129,0.18)]'
                            : 'border-white/5 bg-white/[0.02] text-slate-400 hover:border-white/15 hover:bg-white/[0.05] hover:text-slate-200'
                        }`}
                      >
                        <div className="text-xs font-semibold">{t.label}</div>
                        <div className="mt-0.5 text-[11px] text-slate-400 group-hover:text-slate-300">
                          {t.caption}
                        </div>
                      </button>
                    );
                  })}
                </div>

                <div className="mt-4 rounded-xl border border-white/[0.07] bg-[#060b10]/90 p-4">
                  {previewTab === 'rbac' ? (
                    <div className="space-y-4">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="text-[11px] font-medium uppercase tracking-wider text-slate-400">
                          Simulate /api/admin/verify gate
                        </span>
                        <div className="flex flex-wrap gap-1.5">
                          {(
                            [
                              { id: 'regular', label: 'Unauthorized User' },
                              { id: 'locked', label: '11th Probe (Lockout)' },
                              { id: 'admin', label: 'Authorized Admin' },
                            ] as const
                          ).map((item) => (
                            <button
                              key={item.id}
                              type="button"
                              onClick={() => setRbacActor(item.id)}
                              className={`rounded-lg px-2.5 py-1 text-xs font-medium transition ${
                                rbacActor === item.id
                                  ? item.id === 'regular'
                                    ? 'bg-rose-500 text-white'
                                    : item.id === 'locked'
                                      ? 'bg-amber-400 text-slate-950'
                                      : 'bg-emerald-400 text-slate-950'
                                  : 'border border-white/10 bg-white/[0.04] text-slate-300 hover:bg-white/10'
                              }`}
                            >
                              {item.label}
                            </button>
                          ))}
                        </div>
                      </div>

                      <div className="rounded-lg border border-white/10 bg-black/40 p-3.5">
                        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-white/10 pb-2.5 font-mono text-xs">
                          <span className="text-slate-300">{scenario.tokenState}</span>
                          <span
                            className={`rounded-md px-2 py-0.5 text-[11px] font-semibold ${
                              scenario.tone === 'emerald'
                                ? 'bg-emerald-500/20 text-emerald-300 ring-1 ring-emerald-500/40'
                                : scenario.tone === 'amber'
                                  ? 'bg-amber-500/20 text-amber-200 ring-1 ring-amber-500/40'
                                  : 'bg-rose-500/20 text-rose-300 ring-1 ring-rose-500/40'
                            }`}
                          >
                            {scenario.httpStatus}
                          </span>
                        </div>

                        <div className="mt-3 grid grid-cols-2 gap-2 sm:grid-cols-4">
                          {scenario.steps.map((step) => (
                            <div
                              key={step.name}
                              className={`rounded-lg border px-2.5 py-2 text-[11px] ${
                                step.pass
                                  ? 'border-emerald-500/25 bg-emerald-500/[0.07] text-emerald-200'
                                  : 'border-rose-500/30 bg-rose-500/[0.08] text-rose-200'
                              }`}
                            >
                              <div className="flex items-center gap-1 font-medium">
                                {step.pass ? (
                                  <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-emerald-400" />
                                ) : (
                                  <ShieldAlert className="h-3.5 w-3.5 shrink-0 text-rose-400" />
                                )}
                                <span className="truncate">{step.name}</span>
                              </div>
                            </div>
                          ))}
                        </div>

                        <div className="mt-3 border-t border-white/10 pt-2.5 text-xs">
                          <p className="font-medium text-white">{scenario.outcome}</p>
                          <p className="mt-0.5 text-slate-400">{scenario.detail}</p>
                        </div>
                      </div>
                    </div>
                  ) : previewTab === 'costs' ? (
                    <div className="space-y-4">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="text-[11px] font-medium uppercase tracking-wider text-slate-400">
                          Interactive R2 free-tier estimator
                        </span>
                        <span className="inline-flex items-center gap-1 rounded-md border border-emerald-400/30 bg-emerald-500/10 px-2.5 py-0.5 font-mono text-xs font-semibold text-emerald-300">
                          <DollarSign className="h-3 w-3" />
                          {simR2Monthly.toFixed(2)} / mo
                        </span>
                      </div>

                      <div className="space-y-2 rounded-lg border border-white/10 bg-black/40 p-3.5">
                        <div className="flex justify-between text-xs">
                          <label htmlFor="admin-landing-gb" className="text-slate-300">
                            Simulated Total R2 Storage
                          </label>
                          <span className="font-mono font-semibold text-white">
                            {simStorageGb} GB ({simBillableGb} GB billable &gt;10 GB free)
                          </span>
                        </div>
                        <input
                          id="admin-landing-gb"
                          type="range"
                          min={1}
                          max={200}
                          step={1}
                          value={simStorageGb}
                          onChange={(e) => setSimStorageGb(Number(e.target.value))}
                          className="w-full accent-emerald-400"
                        />
                        <div className="grid grid-cols-3 gap-2 pt-2 font-mono text-[11px]">
                          <div className="rounded-lg border border-white/10 bg-white/[0.03] p-2">
                            <span className="text-slate-500">Neon DB</span>
                            <p className="mt-0.5 text-slate-200">512 MB Free</p>
                          </div>
                          <div className="rounded-lg border border-white/10 bg-white/[0.03] p-2">
                            <span className="text-slate-500">Firebase SSO</span>
                            <p className="mt-0.5 text-slate-200">50K MAU Free</p>
                          </div>
                          <div className="rounded-lg border border-white/10 bg-white/[0.03] p-2">
                            <span className="text-slate-500">R2 Egress</span>
                            <p className="mt-0.5 text-emerald-300">$0.00 Forever</p>
                          </div>
                        </div>
                      </div>
                    </div>
                  ) : (
                    <div className="space-y-4">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="text-[11px] font-medium uppercase tracking-wider text-slate-400">
                          Inspect admin data boundary
                        </span>
                        <div className="flex gap-1.5">
                          <button
                            type="button"
                            onClick={() => setPrivacyScope('blocked')}
                            className={`rounded-lg px-2.5 py-1 text-xs font-medium transition ${
                              privacyScope === 'blocked'
                                ? 'bg-rose-500 text-white'
                                : 'border border-white/10 bg-white/[0.04] text-slate-300 hover:bg-white/10'
                            }`}
                          >
                            Strictly Blocked
                          </button>
                          <button
                            type="button"
                            onClick={() => setPrivacyScope('allowed')}
                            className={`rounded-lg px-2.5 py-1 text-xs font-medium transition ${
                              privacyScope === 'allowed'
                                ? 'bg-emerald-400 text-slate-950'
                                : 'border border-white/10 bg-white/[0.04] text-slate-300 hover:bg-white/10'
                            }`}
                          >
                            Permitted Aggregates
                          </button>
                        </div>
                      </div>

                      <div className="grid gap-2 rounded-lg border border-white/10 bg-black/40 p-3.5 font-mono text-[11px] sm:grid-cols-2">
                        {privacyScope === 'blocked' ? (
                          <>
                            <div className="rounded-lg border border-rose-500/25 bg-rose-500/[0.07] p-2.5 text-rose-200">
                              ✗ media_items.original_name
                            </div>
                            <div className="rounded-lg border border-rose-500/25 bg-rose-500/[0.07] p-2.5 text-rose-200">
                              ✗ media_items.r2_key / thumb_r2_key
                            </div>
                            <div className="rounded-lg border border-rose-500/25 bg-rose-500/[0.07] p-2.5 text-rose-200">
                              ✗ Presigned GET preview / download URLs
                            </div>
                            <div className="rounded-lg border border-rose-500/25 bg-rose-500/[0.07] p-2.5 text-rose-200">
                              ✗ Any user&apos;s photos, videos, or PDFs
                            </div>
                          </>
                        ) : (
                          <>
                            <div className="rounded-lg border border-emerald-500/25 bg-emerald-500/[0.07] p-2.5 text-emerald-200">
                              ✓ Aggregate SUM(file_size) &amp; COUNT(*)
                            </div>
                            <div className="rounded-lg border border-emerald-500/25 bg-emerald-500/[0.07] p-2.5 text-emerald-200">
                              ✓ Live pg_database_size() &amp; billing status
                            </div>
                            <div className="rounded-lg border border-emerald-500/25 bg-emerald-500/[0.07] p-2.5 text-emerald-200">
                              ✓ Edit user_quotas.quota_bytes (10MB–10TB)
                            </div>
                            <div className="rounded-lg border border-emerald-500/25 bg-emerald-500/[0.07] p-2.5 text-emerald-200">
                              ✓ Ban account &amp; revoke refresh tokens
                            </div>
                          </>
                        )}
                      </div>
                    </div>
                  )}
                </div>
              </div>
            </section>

            {/* Right Column: Frosted-Glass Restricted Admin Sign-In Card */}
            <section className="lg:col-span-5">
              <div className="relative overflow-hidden rounded-3xl border border-emerald-400/20 bg-slate-950/70 p-7 shadow-[0_28px_90px_rgba(0,0,0,0.78)] backdrop-blur-2xl sm:p-8">
                <div className="pointer-events-none absolute inset-x-8 top-0 h-px bg-gradient-to-r from-transparent via-emerald-400/75 to-transparent" />

                <div className="flex items-center justify-between">
                  <div className="flex h-12 w-12 items-center justify-center rounded-2xl border border-emerald-400/30 bg-gradient-to-br from-emerald-500/25 to-teal-500/10 text-emerald-300 shadow-[0_0_32px_rgba(16,185,129,0.28)]">
                    <Shield className="h-5 w-5" />
                  </div>
                  <span className="rounded-full border border-emerald-400/25 bg-emerald-500/10 px-3 py-1 font-mono text-[11px] text-emerald-300">
                    Authorized Admin Only
                  </span>
                </div>

                <div className="mt-6 space-y-2">
                  <h2 className="text-2xl font-semibold tracking-tight text-white">
                    Authenticate Administrator
                  </h2>
                  <p className="text-sm leading-relaxed text-slate-400">
                    Sign in with your authorized administrator Google account. All other accounts
                    are rejected by server-side RBAC and signed out automatically.
                  </p>
                </div>

                {!configured ? (
                  <div className="mt-6 rounded-xl border border-amber-500/30 bg-amber-500/10 p-4 text-xs text-amber-200">
                    Firebase Auth is not configured in <code>.env.local</code>.
                  </div>
                ) : (
                  <div className="mt-7 space-y-4">
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => void handleAdminGoogleSignIn()}
                      className="group relative flex w-full items-center justify-center gap-3 rounded-xl bg-white px-5 py-3.5 text-sm font-semibold text-slate-950 shadow-[0_12px_36px_rgba(255,255,255,0.14)] transition hover:bg-slate-100 hover:shadow-[0_14px_42px_rgba(16,185,129,0.28)] active:scale-[0.99] disabled:cursor-not-allowed disabled:opacity-60"
                    >
                      {busy ? (
                        <span className="h-4 w-4 animate-spin rounded-full border-2 border-slate-400 border-t-slate-950" />
                      ) : (
                        GOOGLE_MARK
                      )}
                      <span>
                        {busy ? 'Verifying Admin Account…' : 'Sign in with Admin Google Account'}
                      </span>
                      {!busy ? (
                        <ArrowRight className="h-4 w-4 text-slate-500 transition-transform group-hover:translate-x-0.5 group-hover:text-slate-950" />
                      ) : null}
                    </button>

                    {signInError ? (
                      <div
                        role="alert"
                        className="rounded-xl border border-rose-500/40 bg-rose-500/15 px-3.5 py-3 text-xs leading-relaxed text-rose-200"
                      >
                        {signInError}
                      </div>
                    ) : null}

                    <p className="text-center text-[11px] text-slate-400">
                      Account chooser forced · Every denied attempt is logged &amp; rate-limited
                    </p>
                  </div>
                )}

                <div className="mt-7 grid grid-cols-2 gap-2.5 border-t border-white/10 pt-6">
                  {ADMIN_SECURITY_PILLS.map(({ label, detail, icon: Icon }) => (
                    <div
                      key={label}
                      className="rounded-xl border border-white/[0.07] bg-white/[0.03] p-3 transition hover:border-emerald-400/30 hover:bg-white/[0.05]"
                    >
                      <Icon className="h-4 w-4 text-emerald-300" />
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
          <span>MediaVault Operations Portal · Protected by system-security-master</span>
          <span className="flex items-center gap-1.5 text-slate-400">
            <ShieldCheck className="h-3.5 w-3.5 text-emerald-400" />
            noindex · private, no-store · Dynamic Bundle Isolation
          </span>
        </footer>
      </div>
    );
  }

  // Signed in from / as a regular user who navigated to /admin -> Strict 403 Access Denied screen
  if (roleState !== 'admin') {
    return (
      <div className="relative isolate flex min-h-screen items-center justify-center overflow-hidden bg-[#04080c] px-6 py-12 text-slate-100">
        <div className="pointer-events-none fixed inset-0 -z-10">
          <Image
            src="/images/vault-cover.jpg"
            alt=""
            fill
            sizes="100vw"
            quality={85}
            className="object-cover object-center opacity-35"
          />
          <div className="absolute inset-0 bg-[#04080c]/85" />
        </div>

        <div className="relative z-10 w-full max-w-md rounded-3xl border border-rose-500/35 bg-slate-950/85 p-8 shadow-2xl backdrop-blur-2xl">
          <div className="flex h-12 w-12 items-center justify-center rounded-2xl border border-rose-500/35 bg-rose-500/15 text-rose-400">
            <ShieldAlert className="h-6 w-6" />
          </div>
          <h1 className="mt-5 text-xl font-semibold text-white">
            {roleState === 'error'
              ? 'Unable to verify admin access'
              : '403 — Administrator Access Required'}
          </h1>
          <p className="mt-2 text-sm leading-relaxed text-slate-400">
            {roleState === 'error'
              ? roleError ?? 'Could not reach the server to verify your permissions.'
              : `Your account (${user.email ?? user.uid}) does not have administrator privileges. This attempt has been rejected by the server.`}
          </p>

          <div className="mt-6 flex flex-col gap-2.5">
            {roleState === 'error' ? (
              <button
                type="button"
                onClick={() => {
                  setRoleState('checking');
                  setRetryTick((t) => t + 1);
                }}
                className="inline-flex w-full items-center justify-center gap-2 rounded-xl bg-emerald-600 px-4 py-2.5 text-sm font-medium text-white transition hover:bg-emerald-500"
              >
                <RefreshCw className="h-4 w-4" />
                Retry Verification
              </button>
            ) : (
              <button
                type="button"
                disabled={busy}
                onClick={() => void handleSwitchAccount()}
                className="w-full rounded-xl bg-emerald-600 px-4 py-2.5 text-sm font-medium text-white transition hover:bg-emerald-500 disabled:opacity-50"
              >
                Sign in with an Admin Google Account
              </button>
            )}
            <button
              type="button"
              onClick={() => void signOutAndWipeAll()}
              className="inline-flex w-full items-center justify-center gap-1.5 rounded-xl border border-slate-800 px-4 py-2.5 text-xs font-medium text-slate-300 transition hover:bg-slate-900 hover:text-white"
            >
              <LogOut className="h-3.5 w-3.5" />
              Sign out
            </button>
          </div>
        </div>
      </div>
    );
  }

  // Verified Admin -> Dedicated Admin Portal Shell
  return (
    <div className="min-h-screen bg-[#06080f] text-slate-100">
      <header className="sticky top-0 z-20 border-b border-slate-800/90 bg-slate-950/90 backdrop-blur-xl">
        <div className="mx-auto flex max-w-6xl items-center justify-between gap-4 px-5 py-3.5 md:px-8">
          <button
            type="button"
            onClick={() => window.scrollTo({ top: 0, behavior: 'smooth' })}
            title="MediaVault Admin Dashboard"
            className="group flex items-center gap-3 rounded-xl p-1 -m-1 text-left transition hover:bg-slate-900/70 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500/60"
          >
            <BrandLogo variant="admin" size="sm" />
            <div>
              <div className="flex items-center gap-2">
                <span className="text-sm font-semibold text-white transition group-hover:text-emerald-200">
                  MediaVault Admin
                </span>
                <span className="rounded bg-emerald-500/15 px-1.5 py-0.5 font-mono text-[10px] text-emerald-300">
                  /admin
                </span>
              </div>
              <p className="truncate text-[11px] text-slate-400">{user.email ?? user.uid}</p>
            </div>
          </button>

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => void signOutAndWipeAll()}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-800 px-3 py-1.5 text-xs font-medium text-slate-400 transition hover:bg-slate-900 hover:text-slate-200"
            >
              <LogOut className="h-3.5 w-3.5" />
              Sign out
            </button>
          </div>
        </div>
      </header>

      <main className="p-5 md:p-8">
        <AdminConsole key={user.uid} user={user} />
      </main>
    </div>
  );
}
