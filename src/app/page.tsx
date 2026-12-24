'use client';

import { useEffect, useState } from 'react';
import { onAuthStateChanged, type User } from 'firebase/auth';
import { AuthGate } from '@/components/AuthGate';
import { VaultDashboard } from '@/components/VaultDashboard';
import { getFirebaseClientAuth, isFirebaseConfigured } from '@/lib/firebase-client';

export default function HomePage() {
  const [user, setUser] = useState<User | null>(null);
  const [ready, setReady] = useState(!isFirebaseConfigured());

  useEffect(() => {
    if (!isFirebaseConfigured()) return;
    const auth = getFirebaseClientAuth();
    const unsub = onAuthStateChanged(auth, (u) => {
      setUser(u);
      setReady(true);
    });
    return () => unsub();
  }, []);

  if (!ready) {
    return (
      <div className="flex min-h-screen items-center justify-center text-sm text-slate-400">
        Loading private vault…
      </div>
    );
  }

  if (!user) {
    return <AuthGate />;
  }

  return <VaultDashboard key={user.uid} user={user} />;
}
