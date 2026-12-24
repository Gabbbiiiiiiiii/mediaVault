'use client';

import dynamic from 'next/dynamic';
import Image from 'next/image';
import { useEffect, useRef, useState } from 'react';
import { onAuthStateChanged, signInWithPopup, signOut, type User } from 'firebase/auth';
import { LogOut, RefreshCw, ShieldAlert } from 'lucide-react';
import { AuthGate } from '@/components/AuthGate';
import { verifyUserSession } from '@/lib/api-client';
import {
  getFirebaseClientAuth,
  googleProvider,
  isFirebaseConfigured,
} from '@/lib/firebase-client';

// Code-split VaultDashboard so blocked admin accounts never download User Vault JS chunks
const VaultDashboard = dynamic(
  () => import('@/components/VaultDashboard').then((mod) => mod.VaultDashboard),
  {
    ssr: false,
    loading: () => (
      <div className="flex min-h-screen items-center justify-center bg-[#06080f] text-sm text-slate-400">
        Loading private vault…
      </div>
    ),
  }
);

type UserRoleState = 'idle' | 'checking' | 'user' | 'denied' | 'error';

export default function HomePage() {
  const configured = isFirebaseConfigured();
  const [user, setUser] = useState<User | null>(null);
  const [ready, setReady] = useState(!configured);
  const [roleState, setRoleState] = useState<UserRoleState>('idle');
  const [roleError, setRoleError] = useState<string | null>(null);
  const [signInError, setSignInError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [retryTick, setRetryTick] = useState(0);

  // Tracks explicit sign-in attempts initiated on / so admin accounts are immediately signed out
  const userSignInAttemptRef = useRef(false);

  useEffect(() => {
    if (!configured) return;
    const auth = getFirebaseClientAuth();
    const unsub = onAuthStateChanged(auth, (u) => {
      setUser(u);
      setReady(true);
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
    const initiatedOnUser = userSignInAttemptRef.current;

    verifyUserSession(user, initiatedOnUser)
      .then(async (res) => {
        if (cancelled) return;
        userSignInAttemptRef.current = false;

        if (res.ok) {
          setRoleState('user');
          setSignInError(null);
          return;
        }

        // Strict mutual exclusion: if an admin account attempts to sign in on /, sign out immediately
        if (initiatedOnUser && (res.status === 403 || res.status === 401 || res.status === 429)) {
          setSignInError(
            res.status === 429
              ? res.message
              : 'Access denied: Administrator accounts are restricted to the Admin Portal and cannot sign in to the User Vault.'
          );
          const auth = getFirebaseClientAuth();
          await signOut(auth).catch(() => {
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
        userSignInAttemptRef.current = false;
        setRoleError('Could not reach the server to verify your account access.');
        setRoleState('error');
      });

    return () => {
      cancelled = true;
    };
  }, [user, retryTick]);

  async function handleSwitchToUserAccount() {
    if (!configured || busy) return;
    setSignInError(null);
    setBusy(true);
    userSignInAttemptRef.current = true;
    try {
      const auth = getFirebaseClientAuth();
      await signOut(auth);
      await signInWithPopup(auth, googleProvider);
    } catch (err: unknown) {
      userSignInAttemptRef.current = false;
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

  if (!ready || (user && roleState === 'checking')) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-[#06080f] text-sm text-slate-400">
        {user ? 'Verifying vault access…' : 'Loading private vault…'}
      </div>
    );
  }

  if (!user) {
    return (
      <AuthGate
        externalError={signInError}
        onSignInStart={() => {
          setSignInError(null);
          userSignInAttemptRef.current = true;
        }}
        onSignInCancel={() => {
          userSignInAttemptRef.current = false;
        }}
      />
    );
  }

  // Strict block: Administrator account (or verification failure) must NEVER mount VaultDashboard
  if (roleState !== 'user') {
    return (
      <div className="relative isolate flex min-h-screen items-center justify-center overflow-hidden bg-[#06080f] px-6 py-12 text-slate-100">
        <div className="pointer-events-none fixed inset-0 -z-10">
          <Image
            src="/images/vault-cover.jpg"
            alt=""
            fill
            sizes="100vw"
            quality={85}
            className="object-cover object-center opacity-35"
          />
          <div className="absolute inset-0 bg-[#06080f]/85" />
        </div>

        <div className="relative z-10 w-full max-w-md rounded-3xl border border-rose-500/35 bg-slate-950/85 p-8 shadow-2xl backdrop-blur-2xl">
          <div className="flex h-12 w-12 items-center justify-center rounded-2xl border border-rose-500/35 bg-rose-500/15 text-rose-400">
            <ShieldAlert className="h-6 w-6" />
          </div>
          <h1 className="mt-5 text-xl font-semibold text-white">
            {roleState === 'error'
              ? 'Unable to verify vault access'
              : '403 — Admin Account Restricted'}
          </h1>
          <p className="mt-2 text-sm leading-relaxed text-slate-400">
            {roleState === 'error'
              ? roleError ?? 'Could not reach the server to verify your account access.'
              : `Your account (${user.email ?? user.uid}) is an administrator account. Administrators can only access the Admin Portal and cannot sign in to or use the User Vault.`}
          </p>

          <div className="mt-6 flex flex-col gap-2.5">
            {roleState === 'error' ? (
              <button
                type="button"
                onClick={() => {
                  setRoleState('checking');
                  setRetryTick((t) => t + 1);
                }}
                className="inline-flex w-full items-center justify-center gap-2 rounded-xl bg-indigo-600 px-4 py-2.5 text-sm font-medium text-white transition hover:bg-indigo-500"
              >
                <RefreshCw className="h-4 w-4" />
                Retry Verification
              </button>
            ) : (
              <button
                type="button"
                disabled={busy}
                onClick={() => void handleSwitchToUserAccount()}
                className="w-full rounded-xl bg-indigo-600 px-4 py-2.5 text-sm font-medium text-white transition hover:bg-indigo-500 disabled:opacity-50"
              >
                Sign in with a Standard User Account
              </button>
            )}
            <button
              type="button"
              onClick={() => void signOut(getFirebaseClientAuth())}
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

  return <VaultDashboard key={user.uid} user={user} />;
}
