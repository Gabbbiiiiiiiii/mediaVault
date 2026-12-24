'use client';

import Link from 'next/link';
import { useEffect, useState } from 'react';
import {
  onAuthStateChanged,
  signInWithPopup,
  signOut,
  type User,
} from 'firebase/auth';
import {
  ArrowLeft,
  ArrowRight,
  Lock,
  LogOut,
  Shield,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { fetchCurrentUserRole } from '@/lib/api-client';
import {
  getFirebaseClientAuth,
  googleProvider,
  isFirebaseConfigured,
} from '@/lib/firebase-client';
import { AdminConsole } from './AdminConsole';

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

export function AdminPortalPage() {
  const configured = isFirebaseConfigured();
  const [user, setUser] = useState<User | null>(null);
  const [authReady, setAuthReady] = useState(!configured);
  const [roleState, setRoleState] = useState<RoleState>('idle');
  const [roleError, setRoleError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [signInError, setSignInError] = useState<string | null>(null);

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

    fetchCurrentUserRole(user)
      .then((res) => {
        if (cancelled) return;
        setRoleState(res.isAdmin ? 'admin' : 'denied');
      })
      .catch((err) => {
        if (cancelled) return;
        setRoleError(err instanceof Error ? err.message : 'Failed to verify administrator access');
        setRoleState('error');
      });

    return () => {
      cancelled = true;
    };
  }, [user]);

  async function handleGoogleSignIn() {
    if (!configured || busy) return;
    setSignInError(null);
    setBusy(true);
    try {
      const auth = getFirebaseClientAuth();
      await signInWithPopup(auth, googleProvider);
    } catch (err: unknown) {
      const code =
        typeof err === 'object' && err !== null && 'code' in err
          ? String((err as { code?: unknown }).code)
          : '';
      if (code !== 'auth/popup-closed-by-user' && code !== 'auth/cancelled-popup-request') {
        setSignInError('Google sign-in could not be completed. Please try again.');
      }
    } finally {
      setBusy(false);
    }
  }

  async function handleSwitchAccount() {
    if (!configured || busy) return;
    setBusy(true);
    try {
      const auth = getFirebaseClientAuth();
      await signOut(auth);
      await signInWithPopup(auth, googleProvider);
    } catch {
      // User cancelled or closed popup
    } finally {
      setBusy(false);
    }
  }

  if (!authReady || (user && roleState === 'checking')) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-[#06080f] text-sm text-slate-400">
        {user ? 'Verifying administrator privileges…' : 'Loading Admin Portal…'}
      </div>
    );
  }

  // Signed out -> Dedicated Admin Google Sign-In Gate
  if (!user) {
    return (
      <div className="relative flex min-h-screen flex-col items-center justify-center overflow-hidden bg-[#06080f] px-6 py-12 text-slate-100">
        <div
          className="pointer-events-none absolute inset-0"
          style={{
            background:
              'radial-gradient(640px circle at 50% 30%, rgba(16, 185, 129, 0.12), rgba(99, 102, 241, 0.08) 45%, transparent 75%)',
          }}
        />
        <div className="relative z-10 w-full max-w-md rounded-3xl border border-white/15 bg-slate-950/80 p-8 shadow-[0_24px_80px_rgba(0,0,0,0.75)] backdrop-blur-2xl">
          <div className="flex items-center justify-between">
            <div className="flex h-11 w-11 items-center justify-center rounded-xl border border-emerald-400/30 bg-emerald-500/15 text-emerald-300">
              <Shield className="h-5 w-5" />
            </div>
            <span className="rounded-full border border-emerald-400/25 bg-emerald-500/10 px-2.5 py-1 font-mono text-[11px] text-emerald-300">
              /admin
            </span>
          </div>

          <h1 className="mt-6 text-2xl font-semibold tracking-tight text-white">
            MediaVault Admin Portal
          </h1>
          <p className="mt-2 text-sm leading-relaxed text-slate-400">
            Restricted to verified system administrators. Sign in with an authorized Google account
            to monitor developer billing quotas and manage accounts.
          </p>

          {!configured ? (
            <div className="mt-6 rounded-xl border border-amber-500/30 bg-amber-500/10 p-4 text-xs text-amber-200">
              Firebase Auth is not configured in <code>.env.local</code>.
            </div>
          ) : (
            <div className="mt-7 space-y-3">
              <button
                type="button"
                disabled={busy}
                onClick={() => void handleGoogleSignIn()}
                className="group flex w-full items-center justify-center gap-3 rounded-xl bg-white px-5 py-3.5 text-sm font-semibold text-slate-950 transition hover:bg-slate-100 disabled:opacity-60"
              >
                {GOOGLE_MARK}
                <span>{busy ? 'Opening Google Sign-In…' : 'Sign in with Google'}</span>
                <ArrowRight className="h-4 w-4 text-slate-500 transition-transform group-hover:translate-x-0.5 group-hover:text-slate-950" />
              </button>

              {signInError ? (
                <div
                  role="alert"
                  className="rounded-xl border border-rose-500/35 bg-rose-500/10 px-3.5 py-2.5 text-xs text-rose-200"
                >
                  {signInError}
                </div>
              ) : null}
            </div>
          )}

          <div className="mt-6 flex items-center justify-between border-t border-white/10 pt-5 text-xs">
            <Link
              href="/"
              className="inline-flex items-center gap-1.5 text-slate-400 transition hover:text-white"
            >
              <ArrowLeft className="h-3.5 w-3.5" />
              Back to User Vault
            </Link>
            <span className="inline-flex items-center gap-1 text-[11px] text-slate-500">
              <ShieldCheck className="h-3.5 w-3.5 text-emerald-400" />
              Server RBAC enforced
            </span>
          </div>
        </div>
      </div>
    );
  }

  // Signed in as non-admin OR verification error -> Strict 403 Access Denied screen
  if (roleState !== 'admin') {
    return (
      <div className="flex min-h-screen items-center justify-center bg-[#06080f] px-6 py-12 text-slate-100">
        <div className="w-full max-w-md rounded-3xl border border-rose-500/30 bg-slate-950/90 p-8 shadow-2xl">
          <div className="flex h-12 w-12 items-center justify-center rounded-2xl border border-rose-500/35 bg-rose-500/15 text-rose-400">
            <ShieldAlert className="h-6 w-6" />
          </div>
          <h1 className="mt-5 text-xl font-semibold text-white">
            {roleState === 'error' ? 'Unable to verify admin access' : '403 — Administrator Access Required'}
          </h1>
          <p className="mt-2 text-sm leading-relaxed text-slate-400">
            {roleState === 'error'
              ? roleError ?? 'Could not reach the server to verify your permissions.'
              : `Signed in as ${user.email ?? user.uid}, which does not have administrator privileges for this portal.`}
          </p>

          <div className="mt-6 flex flex-col gap-2.5">
            <Link
              href="/"
              className="inline-flex w-full items-center justify-center gap-2 rounded-xl bg-indigo-600 px-4 py-2.5 text-sm font-medium text-white transition hover:bg-indigo-500"
            >
              <Lock className="h-4 w-4" />
              Go to Your Personal Vault (/)
            </Link>
            <button
              type="button"
              disabled={busy}
              onClick={() => void handleSwitchAccount()}
              className="w-full rounded-xl border border-slate-700 bg-slate-900 px-4 py-2.5 text-xs font-medium text-slate-200 transition hover:bg-slate-800 disabled:opacity-50"
            >
              Switch Google Account
            </button>
            <button
              type="button"
              onClick={() => void signOut(getFirebaseClientAuth())}
              className="inline-flex w-full items-center justify-center gap-1.5 rounded-xl px-4 py-2 text-xs text-slate-400 transition hover:text-slate-200"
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
          <div className="flex items-center gap-3">
            <div className="flex h-9 w-9 items-center justify-center rounded-xl border border-emerald-400/30 bg-emerald-500/15 text-emerald-300">
              <Shield className="h-4 w-4" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <span className="text-sm font-semibold text-white">MediaVault Admin</span>
                <span className="rounded bg-emerald-500/15 px-1.5 py-0.5 font-mono text-[10px] text-emerald-300">
                  /admin
                </span>
              </div>
              <p className="truncate text-[11px] text-slate-400">{user.email ?? user.uid}</p>
            </div>
          </div>

          <div className="flex items-center gap-2">
            <Link
              href="/"
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-800 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 transition hover:bg-slate-800"
            >
              <Lock className="h-3.5 w-3.5 text-indigo-400" />
              User Vault (/)
            </Link>
            <button
              type="button"
              onClick={() => void signOut(getFirebaseClientAuth())}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-800 px-3 py-1.5 text-xs font-medium text-slate-400 transition hover:bg-slate-900 hover:text-slate-200"
            >
              <LogOut className="h-3.5 w-3.5" />
              Sign out
            </button>
          </div>
        </div>
      </header>

      <main className="p-5 md:p-8">
        <AdminConsole user={user} />
      </main>
    </div>
  );
}
