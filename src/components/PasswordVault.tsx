'use client';

import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from 'react';
import { GoogleAuthProvider, reauthenticateWithPopup, type User } from 'firebase/auth';
import {
  AlertTriangle,
  ArrowLeft,
  ArrowRight,
  Check,
  Copy,
  Edit3,
  ExternalLink,
  Eye,
  EyeOff,
  KeyRound,
  Lock,
  Plus,
  RefreshCw,
  Search,
  ShieldCheck,
  Smartphone,
  Sparkles,
  Trash2,
  Unlock,
  X,
} from 'lucide-react';
import {
  ApiClientError,
  completePasswordRecovery,
  createEncryptedPasswordEntry,
  deleteEncryptedPasswordEntry,
  fetchPasswordRecoveryMeta,
  fetchPasswordVault,
  initPasswordVaultSetup,
  resetPasswordVault,
  setupPasswordVaultV2,
  submitPasswordRecoveryChallenge,
  updateEncryptedPasswordEntry,
  updatePasswordRecoverySettings,
  upgradePasswordVaultV1ToV2,
} from '@/lib/api-client';
import type {
  PublicEncryptedPasswordEntry,
  PublicRecoveryMeta,
  PublicVaultConfig,
} from '@/lib/password-handlers';
import {
  base64ToBytes,
  decryptPasswordEntry,
  deriveRecoveryMaterial,
  encryptPasswordEntry,
  evaluatePasswordStrength,
  generateStrongPassword,
  initializeVaultV2,
  MIN_MASTER_PASSPHRASE_LENGTH,
  MIN_RECOVERY_ANSWER_LENGTH,
  normalizeRecoveryAnswer,
  recoverAndRewrapVaultV2,
  rewrapRecoveryEnvelopeV2,
  sanitizeExternalHttpUrl,
  unlockVaultCrypto,
  type PasswordCategory,
  type PasswordEntryPayload,
} from '@/lib/vault-crypto';
import { LocalQrCode } from './LocalQrCode';

interface DecryptedPasswordItem extends PasswordEntryPayload {
  id: string;
  createdAt: string;
  updatedAt: string;
  decryptionError?: boolean;
}

interface PendingServerEnrollment {
  enrollmentId: string;
  vaultId: string;
  recoveryPepper: string;
  totpSecretBase32: string;
  otpauthUri: string;
  expiresAtMs: number;
}

const AUTO_LOCK_MS = 15 * 60 * 1000; // 15 minutes idle auto-lock (wall-clock enforced)
const IDLE_CHECK_INTERVAL_MS = 30 * 1000;
const CLIPBOARD_CLEAR_MS = 30 * 1000;
const MAX_VAULT_PAGES = 10;

const RECOVERY_QUESTION_PRESETS: ReadonlyArray<string> = [
  'Who is your favorite person?',
  'What is your childhood nickname?',
  "What was your first pet's name?",
  'What city were you born in?',
];

const CATEGORIES: ReadonlyArray<{ id: 'all' | PasswordCategory; label: string }> = [
  { id: 'all', label: 'All' },
  { id: 'social', label: 'Social' },
  { id: 'email', label: 'Email' },
  { id: 'finance', label: 'Finance' },
  { id: 'work', label: 'Work' },
  { id: 'other', label: 'Other' },
];

const QUICK_PRESETS: ReadonlyArray<{
  title: string;
  website: string;
  category: PasswordCategory;
}> = [
  { title: 'Facebook', website: 'https://facebook.com', category: 'social' },
  { title: 'Google', website: 'https://accounts.google.com', category: 'email' },
  { title: 'Instagram', website: 'https://instagram.com', category: 'social' },
  { title: 'GitHub', website: 'https://github.com', category: 'work' },
  { title: 'TikTok', website: 'https://tiktok.com', category: 'social' },
];

function categoryStyle(cat: PasswordCategory): string {
  switch (cat) {
    case 'social':
      return 'border-sky-500/30 bg-sky-500/10 text-sky-300';
    case 'email':
      return 'border-indigo-500/30 bg-indigo-500/10 text-indigo-300';
    case 'finance':
      return 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300';
    case 'work':
      return 'border-violet-500/30 bg-violet-500/10 text-violet-300';
    default:
      return 'border-slate-700 bg-slate-800/70 text-slate-300';
  }
}

function strengthBarColor(score: number): string {
  if (score <= 1) return 'bg-rose-500';
  if (score === 2) return 'bg-amber-400';
  if (score === 3) return 'bg-sky-400';
  return 'bg-emerald-400';
}

const EMPTY_FORM: PasswordEntryPayload = {
  title: '',
  website: '',
  username: '',
  password: '',
  notes: '',
  category: 'social',
};

async function reauthWithGoogle(user: User): Promise<void> {
  const provider = new GoogleAuthProvider();
  provider.setCustomParameters({ prompt: 'select_account' });
  await reauthenticateWithPopup(user, provider);
}

export function PasswordVault({ user }: { user: User }) {
  const [loading, setLoading] = useState(true);
  const [loadFailed, setLoadFailed] = useState(false);
  const [configured, setConfigured] = useState(false);
  const [config, setConfig] = useState<PublicVaultConfig | null>(null);
  const [totalEntryCount, setTotalEntryCount] = useState(0);

  // Strictly in-memory non-extractable AES-256-GCM key (DEK for v2, derived key for legacy v1)
  const [vaultKey, setVaultKey] = useState<CryptoKey | null>(null);
  const [items, setItems] = useState<DecryptedPasswordItem[]>([]);

  // Setup (2-Step) & Unlock state
  const [setupStep, setSetupStep] = useState<1 | 2>(1);
  const [passphrase, setPassphrase] = useState('');
  const [confirmPassphrase, setConfirmPassphrase] = useState('');
  const [showMaster, setShowMaster] = useState(false);
  const [recoveryQuestion, setRecoveryQuestion] = useState(RECOVERY_QUESTION_PRESETS[0]!);
  const [recoveryAnswer, setRecoveryAnswer] = useState('');
  const [showRecoveryAnswer, setShowRecoveryAnswer] = useState(false);
  const [enableTotp, setEnableTotp] = useState(true);
  const [totpCode, setTotpCode] = useState('');
  const [enrollment, setEnrollment] = useState<PendingServerEnrollment | null>(null);
  const [initEnrollmentBusy, setInitEnrollmentBusy] = useState(false);

  const [authBusy, setAuthBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  // Non-Destructive Master Passphrase Reset state (Locked screen)
  const [lockedMode, setLockedMode] = useState<'unlock' | 'recover' | 'wipe'>('unlock');
  const [recoveryMeta, setRecoveryMeta] = useState<PublicRecoveryMeta | null>(null);
  const [loadingRecoveryMeta, setLoadingRecoveryMeta] = useState(false);
  const [recoverAnswer, setRecoverAnswer] = useState('');
  const [recoverTotpCode, setRecoverTotpCode] = useState('');
  const [recoverNewPassphrase, setRecoverNewPassphrase] = useState('');
  const [recoverConfirmPassphrase, setRecoverConfirmPassphrase] = useState('');
  const [showRecoverSecrets, setShowRecoverSecrets] = useState(false);

  // Emergency Destructive Wipe state (strict double confirmation)
  const [wipeAckChecked, setWipeAckChecked] = useState(false);
  const [resetConfirmText, setResetConfirmText] = useState('');
  const [resetBusy, setResetBusy] = useState(false);

  // Unlocked Recovery Settings / v1 Upgrade Modal state
  const [settingsModalMode, setSettingsModalMode] = useState<'closed' | 'update_recovery' | 'upgrade'>('closed');
  const [settingsCurrentPass, setSettingsCurrentPass] = useState('');
  const [settingsCurrentTotp, setSettingsCurrentTotp] = useState('');
  const [settingsQuestion, setSettingsQuestion] = useState(RECOVERY_QUESTION_PRESETS[0]!);
  const [settingsAnswer, setSettingsAnswer] = useState('');
  const [settingsEnableTotp, setSettingsEnableTotp] = useState(true);
  const [settingsTotpCode, setSettingsTotpCode] = useState('');
  const [settingsEnrollment, setSettingsEnrollment] = useState<PendingServerEnrollment | null>(null);
  const [settingsBusy, setSettingsBusy] = useState(false);
  const [settingsSessionExpired, setSettingsSessionExpired] = useState(false);

  // Unlocked UI state
  const [search, setSearch] = useState('');
  const [categoryFilter, setCategoryFilter] = useState<'all' | PasswordCategory>('all');
  const [revealedIds, setRevealedIds] = useState<Set<string>>(new Set());
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);
  const [mutatingId, setMutatingId] = useState<string | null>(null);

  // Add / Edit Entry Modal state
  const [modalOpen, setModalOpen] = useState(false);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [form, setForm] = useState<PasswordEntryPayload>(EMPTY_FORM);
  const [showFormPw, setShowFormPw] = useState(false);
  const [showGenerator, setShowGenerator] = useState(false);
  const [genLength, setGenLength] = useState(20);
  const [genUpper, setGenUpper] = useState(true);
  const [genLower, setGenLower] = useState(true);
  const [genNumbers, setGenNumbers] = useState(true);
  const [genSymbols, setGenSymbols] = useState(true);
  const [savingEntry, setSavingEntry] = useState(false);

  // Lifecycle & security refs
  const mountedRef = useRef(true);
  const lockEpochRef = useRef(0);
  const authBusyRef = useRef(false);
  const initBusyRef = useRef(false);
  const settingsBusyRef = useRef(false);
  const settingsModalOpenRef = useRef(false);
  const lockedModeRef = useRef<'unlock' | 'recover' | 'wipe'>('unlock');
  const resetBusyRef = useRef(false);
  const savingRef = useRef(false);
  const lastActivityAtRef = useRef<number>(0);
  const idleTimerRef = useRef<number | null>(null);

  // Clipboard security refs
  const clipboardTimerRef = useRef<number | null>(null);
  const pendingSecretClearRef = useRef(false);
  const secretClearExpiredRef = useRef(false);
  const lastCopiedSecretRef = useRef<string | null>(null);

  const attemptClearSecretClipboard = useCallback(async (immediate: boolean) => {
    if (!pendingSecretClearRef.current) return;

    if (typeof document !== 'undefined' && !document.hasFocus() && !immediate) {
      secretClearExpiredRef.current = true;
      return;
    }

    try {
      let shouldOverwrite = true;
      if (
        !immediate &&
        typeof navigator !== 'undefined' &&
        navigator.permissions &&
        typeof navigator.clipboard?.readText === 'function'
      ) {
        const perm = await navigator.permissions
          .query({ name: 'clipboard-read' as PermissionName })
          .catch(() => null);
        if (perm?.state === 'granted') {
          const current = await navigator.clipboard.readText().catch(() => null);
          if (
            current !== null &&
            lastCopiedSecretRef.current !== null &&
            current !== lastCopiedSecretRef.current
          ) {
            shouldOverwrite = false;
          }
        }
      }

      if (shouldOverwrite && typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText('').catch(() => undefined);
      }
      pendingSecretClearRef.current = false;
      secretClearExpiredRef.current = false;
      lastCopiedSecretRef.current = null;
    } catch {
      if (!immediate) {
        secretClearExpiredRef.current = true;
      } else {
        pendingSecretClearRef.current = false;
        secretClearExpiredRef.current = false;
        lastCopiedSecretRef.current = null;
      }
    }
  }, []);

  const closeModal = useCallback(() => {
    setModalOpen(false);
    setEditingId(null);
    setForm(EMPTY_FORM);
    setShowFormPw(false);
    setShowGenerator(false);
  }, []);

  const closeSettingsModal = useCallback(() => {
    settingsModalOpenRef.current = false;
    setSettingsModalMode('closed');
    setSettingsCurrentPass('');
    setSettingsCurrentTotp('');
    setSettingsAnswer('');
    setSettingsTotpCode('');
    setSettingsEnrollment(null);
    setSettingsSessionExpired(false);
    setError(null);
  }, []);

  const clearRecoveryForms = useCallback(() => {
    setRecoverAnswer('');
    setRecoverTotpCode('');
    setRecoverNewPassphrase('');
    setRecoverConfirmPassphrase('');
    setShowRecoverSecrets(false);
    setWipeAckChecked(false);
    setResetConfirmText('');
  }, []);

  const lockVault = useCallback(
    (reason?: string) => {
      lockEpochRef.current += 1;
      if (clipboardTimerRef.current !== null) {
        window.clearTimeout(clipboardTimerRef.current);
        clipboardTimerRef.current = null;
      }
      void attemptClearSecretClipboard(true);

      setVaultKey(null);
      setItems([]);
      setRevealedIds(new Set());
      setCopiedKey(null);
      setModalOpen(false);
      setEditingId(null);
      setForm(EMPTY_FORM);
      setShowFormPw(false);
      setShowGenerator(false);
      setPassphrase('');
      setConfirmPassphrase('');
      setRecoveryAnswer('');
      setTotpCode('');
      setEnrollment(null);
      setRecoveryMeta(null);
      setSetupStep(1);
      setShowMaster(false);
      setSearch('');
      setCategoryFilter('all');
      setConfirmDeleteId(null);
      lockedModeRef.current = 'unlock';
      setLockedMode('unlock');
      clearRecoveryForms();
      closeSettingsModal();
      setError(null);
      setNotice(reason ?? null);
    },
    [attemptClearSecretClipboard, clearRecoveryForms, closeSettingsModal]
  );

  const loadMetadata = useCallback(async () => {
    setLoading(true);
    setLoadFailed(false);
    setError(null);
    try {
      const res = await fetchPasswordVault(user, { limit: 0 });
      if (!mountedRef.current) return;
      setConfigured(res.configured);
      setConfig(res.config);
      setTotalEntryCount(res.totalCount);
      setLoadFailed(false);
    } catch (err) {
      if (!mountedRef.current) return;
      setLoadFailed(true);
      setError(err instanceof Error ? err.message : 'Failed to load encrypted password vault');
    } finally {
      if (mountedRef.current) setLoading(false);
    }
  }, [user]);

  useEffect(() => {
    mountedRef.current = true;
    let cancelled = false;
    fetchPasswordVault(user, { limit: 0 })
      .then((res) => {
        if (cancelled || !mountedRef.current) return;
        setConfigured(res.configured);
        setConfig(res.config);
        setTotalEntryCount(res.totalCount);
        setLoadFailed(false);
        setError(null);
      })
      .catch((err) => {
        if (cancelled || !mountedRef.current) return;
        setLoadFailed(true);
        setError(err instanceof Error ? err.message : 'Failed to load encrypted password vault');
      })
      .finally(() => {
        if (!cancelled && mountedRef.current) setLoading(false);
      });

    return () => {
      cancelled = true;
      mountedRef.current = false;
      lockEpochRef.current += 1;
      if (clipboardTimerRef.current !== null) {
        window.clearTimeout(clipboardTimerRef.current);
        clipboardTimerRef.current = null;
      }
      if (idleTimerRef.current !== null) {
        window.clearTimeout(idleTimerRef.current);
        idleTimerRef.current = null;
      }
      if (pendingSecretClearRef.current) {
        pendingSecretClearRef.current = false;
        secretClearExpiredRef.current = false;
        lastCopiedSecretRef.current = null;
        if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
          void navigator.clipboard.writeText('').catch(() => undefined);
        }
      }
    };
  }, [user]);

  useEffect(() => {
    const onFocusOrVisible = () => {
      if (document.visibilityState === 'visible' && secretClearExpiredRef.current) {
        void attemptClearSecretClipboard(false);
      }
    };
    window.addEventListener('focus', onFocusOrVisible);
    document.addEventListener('visibilitychange', onFocusOrVisible);
    return () => {
      window.removeEventListener('focus', onFocusOrVisible);
      document.removeEventListener('visibilitychange', onFocusOrVisible);
    };
  }, [attemptClearSecretClipboard]);

  useEffect(() => {
    if (!vaultKey) return;

    lastActivityAtRef.current = Date.now();

    const checkExpiry = (): boolean => {
      if (Date.now() - lastActivityAtRef.current >= AUTO_LOCK_MS) {
        lockVault('Password vault auto-locked after 15 minutes of inactivity.');
        return true;
      }
      return false;
    };

    const scheduleTimer = () => {
      if (idleTimerRef.current !== null) {
        window.clearTimeout(idleTimerRef.current);
      }
      const remaining = Math.max(0, AUTO_LOCK_MS - (Date.now() - lastActivityAtRef.current));
      idleTimerRef.current = window.setTimeout(() => {
        checkExpiry();
      }, remaining);
    };

    const onActivity = () => {
      if (checkExpiry()) return;
      lastActivityAtRef.current = Date.now();
      scheduleTimer();
    };

    const onVisibilityOrFocus = () => {
      if (!checkExpiry()) {
        scheduleTimer();
      }
    };

    scheduleTimer();
    const heartbeat = window.setInterval(checkExpiry, IDLE_CHECK_INTERVAL_MS);
    const activityEvents: Array<keyof WindowEventMap> = ['pointerdown', 'keydown'];
    for (const ev of activityEvents) {
      window.addEventListener(ev, onActivity, { passive: true });
    }
    window.addEventListener('focus', onVisibilityOrFocus);
    document.addEventListener('visibilitychange', onVisibilityOrFocus);

    return () => {
      if (idleTimerRef.current !== null) {
        window.clearTimeout(idleTimerRef.current);
        idleTimerRef.current = null;
      }
      window.clearInterval(heartbeat);
      for (const ev of activityEvents) {
        window.removeEventListener(ev, onActivity);
      }
      window.removeEventListener('focus', onVisibilityOrFocus);
      document.removeEventListener('visibilitychange', onVisibilityOrFocus);
    };
  }, [vaultKey, lockVault]);

  async function decryptAll(
    key: CryptoKey,
    vaultId: string,
    rawEntries: PublicEncryptedPasswordEntry[]
  ): Promise<DecryptedPasswordItem[]> {
    return Promise.all(
      rawEntries.map(async (entry) => {
        try {
          const payload = await decryptPasswordEntry(key, { userId: user.uid, vaultId }, entry);
          return {
            id: entry.id,
            ...payload,
            createdAt: entry.createdAt,
            updatedAt: entry.updatedAt,
          };
        } catch {
          return {
            id: entry.id,
            title: 'Encrypted entry (decryption failed)',
            website: '',
            username: '',
            password: '',
            notes: '',
            category: 'other' as PasswordCategory,
            createdAt: entry.createdAt,
            updatedAt: entry.updatedAt,
            decryptionError: true,
          };
        }
      })
    );
  }

  async function loadAllEncryptedPages(
    expectedVaultId: string
  ): Promise<{ entries: PublicEncryptedPasswordEntry[]; totalCount: number; config: PublicVaultConfig }> {
    const firstPage = await fetchPasswordVault(user, { limit: 100 });
    if (!firstPage.configured || !firstPage.config || firstPage.config.vaultId !== expectedVaultId) {
      throw new Error('Password Vault changed while loading. Please unlock again.');
    }

    const allEncrypted: PublicEncryptedPasswordEntry[] = [...firstPage.entries];
    let cursor = firstPage.nextCursor;
    let pages = 1;
    while (cursor && pages < MAX_VAULT_PAGES) {
      const nextPage = await fetchPasswordVault(user, { limit: 100, cursor });
      if (!nextPage.configured || nextPage.config?.vaultId !== expectedVaultId) {
        throw new Error('Password Vault changed while loading. Please unlock again.');
      }
      allEncrypted.push(...nextPage.entries);
      cursor = nextPage.nextCursor;
      pages += 1;
    }

    return {
      entries: allEncrypted,
      totalCount: firstPage.totalCount,
      config: firstPage.config,
    };
  }

  // First-time Setup Step 1 -> Step 2 (reuses fresh enrollment if user clicked Back & Continue)
  async function handleProceedToRecoveryStep(e: FormEvent) {
    e.preventDefault();
    if (initBusyRef.current) return;
    setError(null);
    setNotice(null);

    if (passphrase.length < MIN_MASTER_PASSPHRASE_LENGTH) {
      setError(`Master passphrase must be at least ${MIN_MASTER_PASSPHRASE_LENGTH} characters.`);
      return;
    }
    if (passphrase !== confirmPassphrase) {
      setError('Master passphrases do not match.');
      return;
    }

    // Preserve active enrollment if still fresh (>2 min remaining) so Back/Continue doesn't invalidate a scanned QR
    if (enrollment && enrollment.expiresAtMs - Date.now() > 120_000) {
      setSetupStep(2);
      return;
    }

    const epoch = lockEpochRef.current;
    initBusyRef.current = true;
    setInitEnrollmentBusy(true);
    try {
      const init = await initPasswordVaultSetup(user, 'setup');
      if (!mountedRef.current || epoch !== lockEpochRef.current) return;
      setEnrollment({
        enrollmentId: init.enrollmentId,
        vaultId: init.vaultId,
        recoveryPepper: init.recoveryPepper,
        totpSecretBase32: init.totpSecretBase32,
        otpauthUri: init.otpauthUri,
        expiresAtMs: Date.now() + init.expiresInSeconds * 1000,
      });
      setSetupStep(2);
    } catch (err) {
      if (!mountedRef.current || epoch !== lockEpochRef.current) return;
      setError(err instanceof Error ? err.message : 'Failed to initialize recovery setup');
    } finally {
      initBusyRef.current = false;
      if (mountedRef.current) setInitEnrollmentBusy(false);
    }
  }

  // First-time Setup Step 2 -> Complete v2 Envelope Vault creation
  async function handleCompleteSetupV2(e: FormEvent) {
    e.preventDefault();
    if (authBusyRef.current || !enrollment) return;
    setError(null);
    setNotice(null);

    const trimmedQuestion = recoveryQuestion.trim();
    if (trimmedQuestion.length < 5 || trimmedQuestion.length > 160) {
      setError('Please enter a recovery question between 5 and 160 characters.');
      return;
    }
    if (normalizeRecoveryAnswer(recoveryAnswer).length < MIN_RECOVERY_ANSWER_LENGTH) {
      setError(`Please enter a recovery answer (at least ${MIN_RECOVERY_ANSWER_LENGTH} characters).`);
      return;
    }
    const cleanTotp = totpCode.replace(/[\s-]+/g, '');
    if (enableTotp && !/^\d{6}$/.test(cleanTotp)) {
      setError(
        'Enter the 6-digit code shown in Microsoft Authenticator (or toggle off Microsoft Authenticator if you want to link it later).'
      );
      return;
    }

    const epoch = lockEpochRef.current;
    authBusyRef.current = true;
    setAuthBusy(true);
    try {
      const { key, setup } = await initializeVaultV2({
        passphrase,
        recoveryQuestion: trimmedQuestion,
        recoveryAnswer,
        recoveryPepper: enrollment.recoveryPepper,
        userId: user.uid,
        vaultId: enrollment.vaultId,
      });

      const saved = await setupPasswordVaultV2(user, {
        enrollmentId: enrollment.enrollmentId,
        ...setup,
        enableTotp,
        ...(enableTotp ? { totpCode: cleanTotp } : {}),
      });
      if (!mountedRef.current || epoch !== lockEpochRef.current) return;

      setConfigured(true);
      setConfig(saved.config);
      setTotalEntryCount(0);
      setVaultKey(key);
      setItems([]);
      setPassphrase('');
      setConfirmPassphrase('');
      setRecoveryAnswer('');
      setTotpCode('');
      setEnrollment(null);
      setSetupStep(1);
      setShowMaster(false);
      setNotice(
        enableTotp
          ? 'Encrypted Password Vault created with Recovery Question + Microsoft Authenticator! You can reset your Master Passphrase anytime without losing saved passwords.'
          : 'Encrypted Password Vault created with Recovery Question enabled! You can also link Microsoft Authenticator anytime from Recovery Settings.'
      );
    } catch (err) {
      if (!mountedRef.current || epoch !== lockEpochRef.current) return;
      if (err instanceof ApiClientError && err.code === 'SETUP_SESSION_EXPIRED') {
        setEnrollment(null);
        setSetupStep(1);
      }
      setError(err instanceof Error ? err.message : 'Failed to create Password Vault');
    } finally {
      authBusyRef.current = false;
      if (mountedRef.current) setAuthBusy(false);
    }
  }

  async function handleUnlockVault(e: FormEvent) {
    e.preventDefault();
    if (authBusyRef.current || resetBusyRef.current || !passphrase) return;

    setError(null);
    setNotice(null);
    const epoch = lockEpochRef.current;
    authBusyRef.current = true;
    setAuthBusy(true);

    try {
      const firstPage = await fetchPasswordVault(user, { limit: 100 });
      if (!mountedRef.current || epoch !== lockEpochRef.current) return;

      if (!firstPage.configured || !firstPage.config) {
        setConfigured(false);
        setConfig(null);
        setTotalEntryCount(0);
        setPassphrase('');
        setError(
          'Your Password Vault was reset on another device. Please set up your vault again.'
        );
        return;
      }

      const activeConfig = firstPage.config;
      const key = await unlockVaultCrypto(passphrase, user.uid, activeConfig);
      if (!mountedRef.current || epoch !== lockEpochRef.current) return;

      const allEncrypted: PublicEncryptedPasswordEntry[] = [...firstPage.entries];
      let cursor = firstPage.nextCursor;
      let pages = 1;
      while (cursor && pages < MAX_VAULT_PAGES) {
        const nextPage = await fetchPasswordVault(user, { limit: 100, cursor });
        if (!mountedRef.current || epoch !== lockEpochRef.current) return;
        if (!nextPage.configured || nextPage.config?.vaultId !== activeConfig.vaultId) {
          throw new Error('Password Vault changed while unlocking. Please try unlocking again.');
        }
        allEncrypted.push(...nextPage.entries);
        cursor = nextPage.nextCursor;
        pages += 1;
      }

      const decrypted = await decryptAll(key, activeConfig.vaultId, allEncrypted);
      if (!mountedRef.current || epoch !== lockEpochRef.current) return;

      setConfigured(true);
      setConfig(activeConfig);
      setTotalEntryCount(firstPage.totalCount);
      setVaultKey(key);
      setItems(decrypted);
      setPassphrase('');
      setShowMaster(false);
    } catch (err) {
      if (!mountedRef.current || epoch !== lockEpochRef.current) return;
      setError(err instanceof Error ? err.message : 'Incorrect master passphrase');
    } finally {
      authBusyRef.current = false;
      if (mountedRef.current) setAuthBusy(false);
    }
  }

  async function openNonDestructiveRecovery() {
    const epoch = lockEpochRef.current;
    setError(null);
    setNotice(null);
    clearRecoveryForms();
    setLoadingRecoveryMeta(true);
    lockedModeRef.current = 'recover';
    setLockedMode('recover');
    try {
      const meta = await fetchPasswordRecoveryMeta(user);
      if (!mountedRef.current || epoch !== lockEpochRef.current || lockedModeRef.current !== 'recover') {
        return;
      }
      setRecoveryMeta(meta);
      if (!meta.recoverable) {
        lockedModeRef.current = 'wipe';
        setLockedMode('wipe');
      }
    } catch (err) {
      if (!mountedRef.current || epoch !== lockEpochRef.current || lockedModeRef.current !== 'recover') {
        return;
      }
      setError(err instanceof Error ? err.message : 'Failed to load recovery details');
      lockedModeRef.current = 'unlock';
      setLockedMode('unlock');
    } finally {
      if (mountedRef.current) setLoadingRecoveryMeta(false);
    }
  }

  // Non-Destructive Master Passphrase Reset: preserves ALL saved passwords!
  async function handleNonDestructiveRecover(e: FormEvent) {
    e.preventDefault();
    if (
      authBusyRef.current ||
      !recoveryMeta?.recoverable ||
      !recoveryMeta.recoverySalt ||
      !recoveryMeta.recoveryIterations ||
      !recoveryMeta.vaultId
    ) {
      return;
    }

    setError(null);
    setNotice(null);

    if (normalizeRecoveryAnswer(recoverAnswer).length < MIN_RECOVERY_ANSWER_LENGTH) {
      setError('Please enter your recovery answer.');
      return;
    }
    const cleanTotp = recoverTotpCode.replace(/[\s-]+/g, '');
    if (recoveryMeta.totpEnabled && !/^\d{6}$/.test(cleanTotp)) {
      setError('Enter the 6-digit code from Microsoft Authenticator.');
      return;
    }
    if (recoverNewPassphrase.length < MIN_MASTER_PASSPHRASE_LENGTH) {
      setError(`New Master Passphrase must be at least ${MIN_MASTER_PASSPHRASE_LENGTH} characters.`);
      return;
    }
    if (recoverNewPassphrase !== recoverConfirmPassphrase) {
      setError('New Master Passphrases do not match.');
      return;
    }

    const epoch = lockEpochRef.current;
    authBusyRef.current = true;
    setAuthBusy(true);

    let clientWrapSecret: Uint8Array<ArrayBuffer> | null = null;
    try {
      const recSalt = base64ToBytes(recoveryMeta.recoverySalt);
      const material = await deriveRecoveryMaterial(
        recoverAnswer,
        recSalt,
        recoveryMeta.recoveryIterations
      );
      clientWrapSecret = material.clientWrapSecret;

      let forceFresh = false;
      let challengeRes;
      try {
        challengeRes = await submitPasswordRecoveryChallenge(user, {
          proofHash: material.proofHash,
          ...(recoveryMeta.totpEnabled ? { totpCode: cleanTotp } : {}),
        });
      } catch (err) {
        if (err instanceof ApiClientError && err.code === 'RECENT_AUTH_REQUIRED') {
          await reauthWithGoogle(user);
          forceFresh = true;
          challengeRes = await submitPasswordRecoveryChallenge(
            user,
            {
              proofHash: material.proofHash,
              ...(recoveryMeta.totpEnabled ? { totpCode: cleanTotp } : {}),
            },
            true
          );
        } else {
          throw err;
        }
      }

      if (!mountedRef.current || epoch !== lockEpochRef.current) return;

      const { key, masterEnvelope } = await recoverAndRewrapVaultV2({
        clientWrapSecret,
        recoveryPepper: challengeRes.recoveryPepper,
        recoveryWrappedDek: challengeRes.recoveryWrappedDek,
        recoveryWrappedDekIv: challengeRes.recoveryWrappedDekIv,
        newPassphrase: recoverNewPassphrase,
        userId: user.uid,
        vaultId: challengeRes.vaultId,
      });

      let completed;
      try {
        completed = await completePasswordRecovery(
          user,
          {
            grantId: challengeRes.grantId,
            vaultId: challengeRes.vaultId,
            ...masterEnvelope,
          },
          forceFresh
        );
      } catch (err) {
        if (err instanceof ApiClientError && err.code === 'RECENT_AUTH_REQUIRED') {
          await reauthWithGoogle(user);
          completed = await completePasswordRecovery(
            user,
            {
              grantId: challengeRes.grantId,
              vaultId: challengeRes.vaultId,
              ...masterEnvelope,
            },
            true
          );
        } else {
          throw err;
        }
      }

      if (!mountedRef.current || epoch !== lockEpochRef.current) return;

      // Reset is already committed on server; update config immediately even if entry fetch hits transient error
      setConfigured(true);
      setConfig(completed.config);
      clearRecoveryForms();
      lockedModeRef.current = 'unlock';
      setLockedMode('unlock');

      try {
        const loaded = await loadAllEncryptedPages(completed.config.vaultId);
        const decrypted = await decryptAll(key, completed.config.vaultId, loaded.entries);
        if (!mountedRef.current || epoch !== lockEpochRef.current) return;
        setTotalEntryCount(loaded.totalCount);
        setVaultKey(key);
        setItems(decrypted);
        setNotice(
          `Master Passphrase reset successfully! All ${decrypted.length} saved ${
            decrypted.length === 1 ? 'password is' : 'passwords are'
          } completely intact.`
        );
      } catch {
        if (!mountedRef.current || epoch !== lockEpochRef.current) return;
        setNotice(
          'Master Passphrase reset succeeded and your saved passwords are safe! Enter your new Master Passphrase below to unlock.'
        );
      }
    } catch (err) {
      if (!mountedRef.current || epoch !== lockEpochRef.current) return;
      setError(
        err instanceof Error
          ? err.message
          : 'Verification failed. Check your recovery answer and authenticator code.'
      );
    } finally {
      clientWrapSecret?.fill(0);
      authBusyRef.current = false;
      if (mountedRef.current) setAuthBusy(false);
    }
  }

  // Emergency Destructive Wipe (buried fallback with strict double confirmation + Google re-auth)
  async function handleEmergencyWipeVault() {
    if (resetBusyRef.current || authBusyRef.current) return;
    if (!wipeAckChecked) {
      setError('Please check the confirmation box acknowledging that all saved passwords will be permanently deleted.');
      return;
    }
    if (resetConfirmText.trim().toUpperCase() !== 'RESET') {
      setError('Type RESET to confirm permanently wiping your Password Vault.');
      return;
    }

    resetBusyRef.current = true;
    setResetBusy(true);
    setError(null);
    try {
      try {
        await resetPasswordVault(user);
      } catch (err) {
        if (err instanceof ApiClientError && err.code === 'RECENT_AUTH_REQUIRED') {
          await reauthWithGoogle(user);
          await resetPasswordVault(user, true);
        } else {
          throw err;
        }
      }

      if (!mountedRef.current) return;
      setConfigured(false);
      setConfig(null);
      setTotalEntryCount(0);
      setSetupStep(1);
      lockVault('Password Vault has been permanently wiped. You can now set up a new vault.');
    } catch (err) {
      if (!mountedRef.current) return;
      setError(err instanceof Error ? err.message : 'Failed to wipe Password Vault');
    } finally {
      resetBusyRef.current = false;
      if (mountedRef.current) setResetBusy(false);
    }
  }

  // Open Recovery Settings (for v2 vaults) OR v1->v2 Upgrade modal
  async function openRecoverySettingsModal(mode: 'update_recovery' | 'upgrade') {
    if (!config || settingsBusyRef.current) return;
    const epoch = lockEpochRef.current;
    settingsBusyRef.current = true;
    settingsModalOpenRef.current = true;
    setError(null);
    setNotice(null);
    setSettingsCurrentPass('');
    setSettingsCurrentTotp('');
    setSettingsQuestion(config.recoveryQuestion ?? RECOVERY_QUESTION_PRESETS[0]!);
    setSettingsAnswer('');
    setSettingsEnableTotp(mode === 'upgrade' ? true : Boolean(config.totpEnabled));
    setSettingsTotpCode('');
    setSettingsEnrollment(null);
    setSettingsSessionExpired(false);
    setSettingsModalMode(mode);
    setSettingsBusy(true);

    try {
      let init;
      try {
        init = await initPasswordVaultSetup(user, mode);
      } catch (err) {
        if (err instanceof ApiClientError && err.code === 'RECENT_AUTH_REQUIRED') {
          await reauthWithGoogle(user);
          init = await initPasswordVaultSetup(user, mode, true);
        } else {
          throw err;
        }
      }
      if (!mountedRef.current || epoch !== lockEpochRef.current || !settingsModalOpenRef.current) {
        return;
      }
      setSettingsEnrollment({
        enrollmentId: init.enrollmentId,
        vaultId: init.vaultId,
        recoveryPepper: init.recoveryPepper,
        totpSecretBase32: init.totpSecretBase32,
        otpauthUri: init.otpauthUri,
        expiresAtMs: Date.now() + init.expiresInSeconds * 1000,
      });
    } catch (err) {
      if (!mountedRef.current || epoch !== lockEpochRef.current) return;
      setError(err instanceof Error ? err.message : 'Failed to open Recovery Settings');
      settingsModalOpenRef.current = false;
      setSettingsModalMode('closed');
    } finally {
      settingsBusyRef.current = false;
      if (mountedRef.current) setSettingsBusy(false);
    }
  }

  async function handleSaveRecoverySettingsOrUpgrade(e: FormEvent) {
    e.preventDefault();
    if (settingsBusyRef.current || !config || !settingsEnrollment || !vaultKey) return;
    setError(null);
    setNotice(null);

    const trimmedQuestion = settingsQuestion.trim();
    if (trimmedQuestion.length < 5 || trimmedQuestion.length > 160) {
      setError('Recovery question must be between 5 and 160 characters.');
      return;
    }
    if (normalizeRecoveryAnswer(settingsAnswer).length < MIN_RECOVERY_ANSWER_LENGTH) {
      setError(`Recovery answer must be at least ${MIN_RECOVERY_ANSWER_LENGTH} characters.`);
      return;
    }
    if (settingsCurrentPass.length < MIN_MASTER_PASSPHRASE_LENGTH) {
      setError('Enter your current Master Passphrase to confirm this change.');
      return;
    }
    const cleanCurrentTotp = settingsCurrentTotp.replace(/[\s-]+/g, '');
    if (
      settingsModalMode === 'update_recovery' &&
      config.totpEnabled &&
      !/^\d{6}$/.test(cleanCurrentTotp)
    ) {
      setError('Enter your current 6-digit Microsoft Authenticator code to confirm this change.');
      return;
    }
    const cleanTotp = settingsTotpCode.replace(/[\s-]+/g, '');
    if (settingsEnableTotp && !/^\d{6}$/.test(cleanTotp)) {
      setError('Enter the 6-digit code shown in Microsoft Authenticator.');
      return;
    }

    const epoch = lockEpochRef.current;
    settingsBusyRef.current = true;
    setSettingsBusy(true);
    try {
      if (settingsModalMode === 'update_recovery') {
        const recEnvelope = await rewrapRecoveryEnvelopeV2({
          currentPassphrase: settingsCurrentPass,
          config,
          newRecoveryQuestion: trimmedQuestion,
          newRecoveryAnswer: settingsAnswer,
          newRecoveryPepper: settingsEnrollment.recoveryPepper,
          userId: user.uid,
        });

        const payload = {
          enrollmentId: settingsEnrollment.enrollmentId,
          vaultId: config.vaultId,
          ...recEnvelope,
          ...(config.totpEnabled ? { currentTotpCode: cleanCurrentTotp } : {}),
          enableTotp: settingsEnableTotp,
          ...(settingsEnableTotp ? { totpCode: cleanTotp } : {}),
        };

        let res;
        try {
          res = await updatePasswordRecoverySettings(user, payload);
        } catch (err) {
          if (err instanceof ApiClientError && err.code === 'RECENT_AUTH_REQUIRED') {
            await reauthWithGoogle(user);
            res = await updatePasswordRecoverySettings(user, payload, true);
          } else {
            throw err;
          }
        }

        if (!mountedRef.current || epoch !== lockEpochRef.current) return;
        setConfig(res.config);
        closeSettingsModal();
        setNotice(
          settingsEnableTotp
            ? 'Recovery Question & Microsoft Authenticator 2FA updated!'
            : 'Recovery Question updated (Microsoft Authenticator disabled).'
        );
      } else if (settingsModalMode === 'upgrade') {
        await unlockVaultCrypto(settingsCurrentPass, user.uid, config);

        const loaded = await loadAllEncryptedPages(config.vaultId);
        const decryptedItems = await decryptAll(vaultKey, config.vaultId, loaded.entries);
        if (decryptedItems.some((it) => it.decryptionError)) {
          throw new Error('One or more legacy entries could not be decrypted; upgrade aborted safely.');
        }

        const { key: newDek, setup } = await initializeVaultV2({
          passphrase: settingsCurrentPass,
          recoveryQuestion: trimmedQuestion,
          recoveryAnswer: settingsAnswer,
          recoveryPepper: settingsEnrollment.recoveryPepper,
          userId: user.uid,
          vaultId: config.vaultId,
        });

        const reencryptedEntries = await Promise.all(
          decryptedItems.map(async (item) => {
            const blob = await encryptPasswordEntry(
              newDek,
              { userId: user.uid, vaultId: config.vaultId, entryId: item.id, version: 2 },
              {
                title: item.title,
                website: item.website,
                username: item.username,
                password: item.password,
                notes: item.notes,
                category: item.category,
              }
            );
            return {
              id: blob.id,
              iv: blob.iv,
              ciphertext: blob.ciphertext,
              version: 2 as const,
            };
          })
        );

        const upgradePayload = {
          enrollmentId: settingsEnrollment.enrollmentId,
          ...setup,
          enableTotp: settingsEnableTotp,
          ...(settingsEnableTotp ? { totpCode: cleanTotp } : {}),
          entries: reencryptedEntries,
        };

        let res;
        try {
          res = await upgradePasswordVaultV1ToV2(user, upgradePayload);
        } catch (err) {
          if (err instanceof ApiClientError && err.code === 'RECENT_AUTH_REQUIRED') {
            await reauthWithGoogle(user);
            res = await upgradePasswordVaultV1ToV2(user, upgradePayload, true);
          } else {
            throw err;
          }
        }

        if (!mountedRef.current || epoch !== lockEpochRef.current) return;
        setConfig(res.config);
        setTotalEntryCount(loaded.totalCount);
        setVaultKey(newDek);
        setItems(decryptedItems);
        closeSettingsModal();
        setNotice(
          `Vault upgraded to v2! Non-destructive Master Passphrase reset is now active for all ${decryptedItems.length} saved passwords.`
        );
      }
    } catch (err) {
      if (!mountedRef.current || epoch !== lockEpochRef.current) return;
      if (err instanceof ApiClientError && err.code === 'SETUP_SESSION_EXPIRED') {
        setSettingsSessionExpired(true);
      }
      setError(err instanceof Error ? err.message : 'Failed to save recovery settings');
    } finally {
      settingsBusyRef.current = false;
      if (mountedRef.current) setSettingsBusy(false);
    }
  }

  function openAddModal() {
    setEditingId(null);
    setForm(EMPTY_FORM);
    setShowFormPw(false);
    setShowGenerator(false);
    setError(null);
    setModalOpen(true);
  }

  function openEditModal(item: DecryptedPasswordItem) {
    setEditingId(item.id);
    setForm({
      title: item.title,
      website: item.website,
      username: item.username,
      password: item.password,
      notes: item.notes,
      category: item.category,
    });
    setShowFormPw(false);
    setShowGenerator(false);
    setError(null);
    setModalOpen(true);
  }

  async function handleSaveEntry(e: FormEvent) {
    e.preventDefault();
    if (savingRef.current || !vaultKey || !config) return;
    if (!form.title.trim() || !form.username.trim() || !form.password) {
      setError('Account name, username/email, and password are required.');
      return;
    }

    const epoch = lockEpochRef.current;
    const activeVaultId = config.vaultId;
    const activeVersion: 1 | 2 = config.version === 1 ? 1 : 2;
    const targetEditId = editingId;

    savingRef.current = true;
    setSavingEntry(true);
    setError(null);
    setNotice(null);
    try {
      const encrypted = await encryptPasswordEntry(
        vaultKey,
        {
          userId: user.uid,
          vaultId: activeVaultId,
          entryId: targetEditId ?? undefined,
          version: activeVersion,
        },
        form
      );

      if (targetEditId) {
        const { entry } = await updateEncryptedPasswordEntry(user, targetEditId, {
          vaultId: encrypted.vaultId,
          iv: encrypted.iv,
          ciphertext: encrypted.ciphertext,
          version: encrypted.version,
        });
        if (!mountedRef.current || epoch !== lockEpochRef.current) return;

        const decrypted = await decryptPasswordEntry(
          vaultKey,
          { userId: user.uid, vaultId: activeVaultId },
          entry
        );
        if (!mountedRef.current || epoch !== lockEpochRef.current) return;

        setItems((prev) =>
          prev.map((it) =>
            it.id === targetEditId
              ? {
                  id: entry.id,
                  ...decrypted,
                  createdAt: entry.createdAt,
                  updatedAt: entry.updatedAt,
                }
              : it
          )
        );
        setNotice('Encrypted login updated with a fresh AES-GCM nonce.');
      } else {
        const { entry } = await createEncryptedPasswordEntry(user, encrypted);
        if (!mountedRef.current || epoch !== lockEpochRef.current) return;

        const decrypted = await decryptPasswordEntry(
          vaultKey,
          { userId: user.uid, vaultId: activeVaultId },
          entry
        );
        if (!mountedRef.current || epoch !== lockEpochRef.current) return;

        setItems((prev) => [
          {
            id: entry.id,
            ...decrypted,
            createdAt: entry.createdAt,
            updatedAt: entry.updatedAt,
          },
          ...prev,
        ]);
        setTotalEntryCount((c) => c + 1);
        setNotice('Encrypted login saved to your Password Vault.');
      }

      closeModal();
    } catch (err) {
      if (!mountedRef.current || epoch !== lockEpochRef.current) return;
      if (err instanceof ApiClientError && err.code === 'VAULT_EPOCH_MISMATCH') {
        lockVault('Your Password Vault was updated on another device. Please unlock again.');
        return;
      }
      setError(err instanceof Error ? err.message : 'Failed to save encrypted password');
    } finally {
      savingRef.current = false;
      if (mountedRef.current) setSavingEntry(false);
    }
  }

  async function handleDeleteEntry(id: string) {
    const epoch = lockEpochRef.current;
    setMutatingId(id);
    setError(null);
    setNotice(null);
    try {
      await deleteEncryptedPasswordEntry(user, id);
      if (!mountedRef.current || epoch !== lockEpochRef.current) return;
      setItems((prev) => prev.filter((it) => it.id !== id));
      setTotalEntryCount((c) => Math.max(0, c - 1));
      setConfirmDeleteId(null);
      setNotice('Password entry permanently deleted.');
    } catch (err) {
      if (!mountedRef.current || epoch !== lockEpochRef.current) return;
      setError(err instanceof Error ? err.message : 'Failed to delete entry');
    } finally {
      if (mountedRef.current) setMutatingId(null);
    }
  }

  async function copyToClipboard(key: string, value: string, isSecret: boolean) {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedKey(key);
      if (clipboardTimerRef.current !== null) {
        window.clearTimeout(clipboardTimerRef.current);
        clipboardTimerRef.current = null;
      }

      if (isSecret) {
        pendingSecretClearRef.current = true;
        secretClearExpiredRef.current = false;
        lastCopiedSecretRef.current = value;
        clipboardTimerRef.current = window.setTimeout(() => {
          clipboardTimerRef.current = null;
          void attemptClearSecretClipboard(false);
          if (mountedRef.current) {
            setCopiedKey((prev) => (prev === key ? null : prev));
          }
        }, CLIPBOARD_CLEAR_MS);
      } else {
        pendingSecretClearRef.current = false;
        secretClearExpiredRef.current = false;
        lastCopiedSecretRef.current = null;
        clipboardTimerRef.current = window.setTimeout(() => {
          clipboardTimerRef.current = null;
          if (mountedRef.current) {
            setCopiedKey((prev) => (prev === key ? null : prev));
          }
        }, 2000);
      }
    } catch {
      setError('Unable to access clipboard in this browser.');
    }
  }

  function toggleReveal(id: string) {
    setRevealedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }

  function handleGeneratePassword() {
    const generated = generateStrongPassword({
      length: genLength,
      uppercase: genUpper,
      lowercase: genLower,
      numbers: genNumbers,
      symbols: genSymbols,
    });
    setForm((prev) => ({ ...prev, password: generated }));
    setShowFormPw(true);
  }

  const filteredItems = useMemo(() => {
    const q = search.trim().toLowerCase();
    return items.filter((item) => {
      if (categoryFilter !== 'all' && item.category !== categoryFilter) return false;
      if (!q) return true;
      return (
        item.title.toLowerCase().includes(q) ||
        item.username.toLowerCase().includes(q) ||
        item.website.toLowerCase().includes(q) ||
        item.notes.toLowerCase().includes(q)
      );
    });
  }, [items, search, categoryFilter]);

  const masterStrength = evaluatePasswordStrength(passphrase);
  const recoverStrength = evaluatePasswordStrength(recoverNewPassphrase);
  const formStrength = evaluatePasswordStrength(form.password);

  if (loading) {
    return (
      <div className="mx-auto max-w-4xl space-y-4">
        <div className="h-32 animate-pulse rounded-2xl border border-slate-800 bg-slate-900/60" />
        <div className="h-52 animate-pulse rounded-2xl border border-slate-800 bg-slate-900/60" />
      </div>
    );
  }

  if (loadFailed) {
    return (
      <div className="mx-auto max-w-xl rounded-3xl border border-rose-500/35 bg-slate-950/90 p-7 text-center shadow-2xl">
        <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-2xl border border-rose-500/35 bg-rose-500/15 text-rose-300">
          <AlertTriangle className="h-5 w-5" />
        </div>
        <h3 className="mt-4 text-base font-semibold text-white">Unable to load Password Vault</h3>
        <p className="mt-1.5 text-xs text-rose-200/90">
          {error ?? 'A network error occurred while checking your vault status.'}
        </p>
        <button
          type="button"
          onClick={() => void loadMetadata()}
          className="mt-5 inline-flex items-center gap-2 rounded-xl bg-indigo-600 px-4 py-2.5 text-xs font-semibold text-white transition hover:bg-indigo-500"
        >
          <RefreshCw className="h-3.5 w-3.5" />
          Retry
        </button>
      </div>
    );
  }

  return (
    <div className="mx-auto max-w-5xl space-y-6">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2.5">
            <h2 className="text-xl font-semibold tracking-tight text-white">Password Vault</h2>
            <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-0.5 font-mono text-[11px] font-medium text-emerald-300">
              <ShieldCheck className="h-3.5 w-3.5" />
              Zero-Knowledge AES-256-GCM
            </span>
          </div>
          <p className="text-xs text-slate-400">
            Save your Facebook, Google, banking, and work passwords securely—encrypted in your
            browser with non-destructive Master Passphrase recovery.
          </p>
        </div>

        {vaultKey ? (
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={openAddModal}
              className="inline-flex items-center gap-1.5 rounded-xl bg-indigo-600 px-3.5 py-2 text-xs font-semibold text-white transition hover:bg-indigo-500"
            >
              <Plus className="h-4 w-4" />
              Add Password
            </button>
            {config?.version === 2 ? (
              <button
                type="button"
                disabled={settingsBusy}
                onClick={() => void openRecoverySettingsModal('update_recovery')}
                className="inline-flex items-center gap-1.5 rounded-xl border border-slate-700 bg-slate-900 px-3 py-2 text-xs font-medium text-slate-200 transition hover:bg-slate-800 disabled:opacity-50"
              >
                <Smartphone className="h-3.5 w-3.5 text-emerald-300" />
                {config.totpEnabled ? 'Recovery & 2FA' : 'Link Authenticator'}
              </button>
            ) : null}
            <button
              type="button"
              onClick={() => lockVault('Password Vault locked.')}
              className="inline-flex items-center gap-1.5 rounded-xl border border-slate-700 bg-slate-900 px-3 py-2 text-xs font-medium text-slate-200 transition hover:bg-slate-800"
            >
              <Lock className="h-3.5 w-3.5 text-amber-300" />
              Lock Vault
            </button>
          </div>
        ) : null}
      </div>

      {error ? (
        <div
          role="alert"
          className="rounded-xl border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-xs text-rose-200"
        >
          {error}
        </div>
      ) : null}

      {notice ? (
        <div className="flex items-center justify-between gap-2 rounded-xl border border-emerald-500/35 bg-emerald-500/10 px-4 py-2.5 text-xs text-emerald-200">
          <span className="flex items-center gap-2">
            <ShieldCheck className="h-4 w-4 shrink-0 text-emerald-400" />
            {notice}
          </span>
          <button
            type="button"
            onClick={() => setNotice(null)}
            className="text-emerald-300/70 hover:text-emerald-200"
            aria-label="Dismiss notice"
          >
            <X className="h-3.5 w-3.5" />
          </button>
        </div>
      ) : null}

      {/* STATE 1: First-time 2-Step Setup Wizard (v2 Envelope Encryption + Recovery Question + Optional Microsoft Authenticator) */}
      {!configured ? (
        <div className="mx-auto max-w-xl rounded-3xl border border-slate-800 bg-slate-950/90 p-7 shadow-2xl">
          <div className="flex items-center justify-between">
            <div className="flex h-12 w-12 items-center justify-center rounded-2xl border border-indigo-400/30 bg-indigo-500/15 text-indigo-300">
              {setupStep === 1 ? <KeyRound className="h-6 w-6" /> : <ShieldCheck className="h-6 w-6" />}
            </div>
            <span className="rounded-full border border-indigo-500/30 bg-indigo-500/10 px-3 py-1 font-mono text-[11px] text-indigo-200">
              Step {setupStep} of 2
            </span>
          </div>

          {setupStep === 1 ? (
            <>
              <h3 className="mt-5 text-lg font-semibold text-white">
                Create your Vault Master Passphrase
              </h3>
              <p className="mt-1.5 text-xs leading-relaxed text-slate-400">
                Your Master Passphrase unlocks your passwords locally in your browser. Next,
                you&apos;ll set up a simple recovery check so you can reset it anytime{' '}
                <strong className="text-emerald-300">without losing your saved passwords</strong>.
              </p>

              <form
                autoComplete="off"
                onSubmit={(e) => void handleProceedToRecoveryStep(e)}
                className="mt-6 space-y-4"
              >
                <div>
                  <label
                    htmlFor="setup-master"
                    className="mb-1.5 block text-xs font-medium text-slate-300"
                  >
                    Master Passphrase (min {MIN_MASTER_PASSPHRASE_LENGTH} characters)
                  </label>
                  <div className="relative">
                    <input
                      id="setup-master"
                      type={showMaster ? 'text' : 'password'}
                      required
                      minLength={MIN_MASTER_PASSPHRASE_LENGTH}
                      autoComplete="off"
                      data-1p-ignore="true"
                      data-lpignore="true"
                      value={passphrase}
                      onChange={(e) => setPassphrase(e.target.value)}
                      placeholder="Use a memorable phrase"
                      className="w-full rounded-xl border border-slate-800 bg-slate-900 py-2.5 pl-3.5 pr-10 text-sm text-white placeholder-slate-500 outline-none focus:border-indigo-500"
                    />
                    <button
                      type="button"
                      onClick={() => setShowMaster((v) => !v)}
                      aria-label={showMaster ? 'Hide passphrase' : 'Show passphrase'}
                      className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-400 hover:text-white"
                    >
                      {showMaster ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                    </button>
                  </div>
                  {passphrase ? (
                    <div className="mt-2 space-y-1">
                      <div className="h-1.5 w-full overflow-hidden rounded-full bg-slate-800">
                        <div
                          className={`h-full rounded-full transition-all ${strengthBarColor(masterStrength.score)}`}
                          style={{ width: `${Math.max(15, (masterStrength.score / 4) * 100)}%` }}
                        />
                      </div>
                      <p className="text-[11px] text-slate-400">
                        Strength:{' '}
                        <span className="font-medium text-slate-200">{masterStrength.label}</span>
                      </p>
                    </div>
                  ) : null}
                </div>

                <div>
                  <label
                    htmlFor="confirm-master"
                    className="mb-1.5 block text-xs font-medium text-slate-300"
                  >
                    Confirm Master Passphrase
                  </label>
                  <input
                    id="confirm-master"
                    type={showMaster ? 'text' : 'password'}
                    required
                    minLength={MIN_MASTER_PASSPHRASE_LENGTH}
                    autoComplete="off"
                    data-1p-ignore="true"
                    data-lpignore="true"
                    value={confirmPassphrase}
                    onChange={(e) => setConfirmPassphrase(e.target.value)}
                    placeholder="Re-enter your master passphrase"
                    className="w-full rounded-xl border border-slate-800 bg-slate-900 px-3.5 py-2.5 text-sm text-white placeholder-slate-500 outline-none focus:border-indigo-500"
                  />
                </div>

                <button
                  type="submit"
                  disabled={initEnrollmentBusy}
                  className="inline-flex w-full items-center justify-center gap-2 rounded-xl bg-indigo-600 px-4 py-3 text-sm font-semibold text-white transition hover:bg-indigo-500 disabled:opacity-50"
                >
                  {initEnrollmentBusy ? 'Preparing Recovery Setup…' : 'Continue to Recovery Setup'}
                  <ArrowRight className="h-4 w-4" />
                </button>
              </form>
            </>
          ) : (
            <>
              <h3 className="mt-5 text-lg font-semibold text-white">
                Set up Password Recovery (Never Lose Your Passwords)
              </h3>
              <p className="mt-1.5 text-xs leading-relaxed text-slate-400">
                If you ever forget your Master Passphrase, answer your personal question (and enter
                your Microsoft Authenticator code if linked) to reset it while keeping every saved
                password safe.
              </p>

              <form
                autoComplete="off"
                onSubmit={(e) => void handleCompleteSetupV2(e)}
                className="mt-5 space-y-5"
              >
                {/* Recovery Question & Answer */}
                <div className="space-y-3 rounded-2xl border border-slate-800 bg-slate-900/40 p-4">
                  <div>
                    <label
                      htmlFor="rec-question"
                      className="mb-1.5 block text-xs font-medium text-slate-200"
                    >
                      1. Personal Recovery Question *
                    </label>
                    <div className="mb-2 flex flex-wrap gap-1.5">
                      {RECOVERY_QUESTION_PRESETS.map((q) => (
                        <button
                          key={q}
                          type="button"
                          onClick={() => setRecoveryQuestion(q)}
                          className={`rounded-lg border px-2 py-1 text-[11px] transition ${
                            recoveryQuestion === q
                              ? 'border-indigo-400/50 bg-indigo-500/20 text-indigo-200'
                              : 'border-slate-800 bg-slate-950 text-slate-400 hover:text-slate-200'
                          }`}
                        >
                          {q}
                        </button>
                      ))}
                    </div>
                    <input
                      id="rec-question"
                      type="text"
                      required
                      minLength={5}
                      maxLength={160}
                      value={recoveryQuestion}
                      onChange={(e) => setRecoveryQuestion(e.target.value)}
                      placeholder="e.g. Who is your favorite person?"
                      className="w-full rounded-xl border border-slate-800 bg-slate-950 px-3 py-2 text-xs text-white placeholder-slate-500 outline-none focus:border-indigo-500"
                    />
                  </div>

                  <div>
                    <label
                      htmlFor="rec-answer"
                      className="mb-1.5 block text-xs font-medium text-slate-200"
                    >
                      Your Secret Answer * (never stored in plaintext)
                    </label>
                    <div className="relative">
                      <input
                        id="rec-answer"
                        type={showRecoveryAnswer ? 'text' : 'password'}
                        required
                        minLength={MIN_RECOVERY_ANSWER_LENGTH}
                        maxLength={200}
                        autoComplete="off"
                        data-1p-ignore="true"
                        data-lpignore="true"
                        value={recoveryAnswer}
                        onChange={(e) => setRecoveryAnswer(e.target.value)}
                        placeholder="Enter your answer (not case-sensitive)"
                        className="w-full rounded-xl border border-slate-800 bg-slate-950 py-2 pl-3 pr-10 text-xs text-white placeholder-slate-500 outline-none focus:border-indigo-500"
                      />
                      <button
                        type="button"
                        onClick={() => setShowRecoveryAnswer((v) => !v)}
                        aria-label={showRecoveryAnswer ? 'Hide answer' : 'Show answer'}
                        className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-400 hover:text-white"
                      >
                        {showRecoveryAnswer ? (
                          <EyeOff className="h-4 w-4" />
                        ) : (
                          <Eye className="h-4 w-4" />
                        )}
                      </button>
                    </div>
                  </div>
                </div>

                {/* Optional Microsoft Authenticator (Recommended) */}
                <div className="space-y-3 rounded-2xl border border-emerald-500/25 bg-emerald-500/[0.04] p-4">
                  <div className="flex items-start justify-between gap-3">
                    <div>
                      <div className="flex items-center gap-2">
                        <Smartphone className="h-4 w-4 text-emerald-300" />
                        <span className="text-xs font-semibold text-white">
                          2. Microsoft Authenticator (Recommended)
                        </span>
                      </div>
                      <p className="mt-1 text-[11px] leading-relaxed text-slate-400">
                        Adds a 6-digit verification code from your phone before anyone can reset
                        your Master Passphrase. Optional — you can also link it later.
                      </p>
                    </div>
                    <label className="inline-flex cursor-pointer items-center gap-2 text-xs font-medium text-emerald-200">
                      <input
                        type="checkbox"
                        checked={enableTotp}
                        onChange={(e) => setEnableTotp(e.target.checked)}
                        className="h-4 w-4 accent-emerald-500"
                      />
                      Enable
                    </label>
                  </div>

                  {enableTotp && enrollment ? (
                    <div className="space-y-3 border-t border-emerald-500/20 pt-3">
                      <div className="flex flex-col items-center gap-4 sm:flex-row sm:items-start">
                        <LocalQrCode
                          value={enrollment.otpauthUri}
                          size={156}
                          label="Microsoft Authenticator QR code"
                        />
                        <div className="min-w-0 flex-1 space-y-2 text-[11px] text-slate-300">
                          <p className="font-medium text-white">How to link Microsoft Authenticator:</p>
                          <ol className="list-decimal space-y-1 pl-4 text-slate-400">
                            <li>Open <strong className="text-slate-200">Microsoft Authenticator</strong> on your phone.</li>
                            <li>Tap <strong className="text-slate-200">+</strong> → <strong className="text-slate-200">Other account (Google, Facebook, etc.)</strong>.</li>
                            <li>Scan this QR code (or enter the manual key below).</li>
                          </ol>
                          <div className="flex items-center gap-1.5 pt-1">
                            <code className="flex-1 truncate rounded-lg border border-slate-800 bg-black/50 px-2 py-1 font-mono text-[10px] text-emerald-300">
                              {enrollment.totpSecretBase32}
                            </code>
                            <button
                              type="button"
                              onClick={() =>
                                void copyToClipboard('totp-setup', enrollment.totpSecretBase32, true)
                              }
                              className="shrink-0 rounded-lg border border-slate-700 bg-slate-900 px-2 py-1 text-[10px] text-slate-200 hover:bg-slate-800"
                            >
                              {copiedKey === 'totp-setup' ? 'Copied (30s)' : 'Copy Key'}
                            </button>
                          </div>
                        </div>
                      </div>

                      <div>
                        <label
                          htmlFor="setup-totp-code"
                          className="mb-1 block text-xs font-medium text-slate-200"
                        >
                          Enter the 6-digit code from Microsoft Authenticator *
                        </label>
                        <input
                          id="setup-totp-code"
                          type="text"
                          inputMode="numeric"
                          required={enableTotp}
                          maxLength={12}
                          autoComplete="one-time-code"
                          value={totpCode}
                          onChange={(e) => setTotpCode(e.target.value)}
                          placeholder="000000"
                          className="w-44 rounded-xl border border-emerald-500/35 bg-slate-950 px-3.5 py-2 text-center font-mono text-sm tracking-[0.25em] text-white outline-none focus:border-emerald-400"
                        />
                      </div>
                    </div>
                  ) : null}
                </div>

                <div className="flex items-center gap-2.5">
                  <button
                    type="button"
                    disabled={authBusy}
                    onClick={() => {
                      setError(null);
                      setSetupStep(1);
                    }}
                    className="inline-flex items-center gap-1.5 rounded-xl border border-slate-800 px-4 py-3 text-xs font-medium text-slate-300 hover:bg-slate-900 disabled:opacity-50"
                  >
                    <ArrowLeft className="h-3.5 w-3.5" />
                    Back
                  </button>
                  <button
                    type="submit"
                    disabled={authBusy}
                    className="flex-1 rounded-xl bg-indigo-600 px-4 py-3 text-sm font-semibold text-white transition hover:bg-indigo-500 disabled:opacity-50"
                  >
                    {authBusy ? 'Encrypting & Creating Vault…' : 'Create Recoverable Password Vault'}
                  </button>
                </div>
              </form>
            </>
          )}
        </div>
      ) : !vaultKey ? (
        /* STATE 2: Locked Vault (Unlock / Non-Destructive Reset / Emergency Wipe) */
        <div className="mx-auto max-w-xl rounded-3xl border border-slate-800 bg-slate-950/90 p-7 shadow-2xl">
          {lockedMode === 'unlock' ? (
            <>
              <div className="flex items-center justify-between">
                <div className="flex h-12 w-12 items-center justify-center rounded-2xl border border-emerald-400/30 bg-emerald-500/15 text-emerald-300">
                  <Lock className="h-5 w-5" />
                </div>
                <span className="rounded-full border border-slate-800 bg-slate-900 px-3 py-1 font-mono text-[11px] text-slate-300">
                  {totalEntryCount} encrypted {totalEntryCount === 1 ? 'login' : 'logins'}
                </span>
              </div>

              <h3 className="mt-5 text-lg font-semibold text-white">Unlock your Password Vault</h3>
              <p className="mt-1 text-xs leading-relaxed text-slate-400">
                Enter your Master Passphrase to decrypt your saved passwords locally in browser
                memory. Auto-locks after 15 minutes of inactivity.
              </p>

              <form
                autoComplete="off"
                onSubmit={(e) => void handleUnlockVault(e)}
                className="mt-6 space-y-4"
              >
                <div className="relative">
                  <input
                    type={showMaster ? 'text' : 'password'}
                    required
                    autoFocus
                    autoComplete="off"
                    data-1p-ignore="true"
                    data-lpignore="true"
                    value={passphrase}
                    onChange={(e) => setPassphrase(e.target.value)}
                    placeholder="Enter your Master Passphrase"
                    className="w-full rounded-xl border border-slate-800 bg-slate-900 py-3 pl-3.5 pr-10 text-sm text-white placeholder-slate-500 outline-none focus:border-emerald-500"
                  />
                  <button
                    type="button"
                    onClick={() => setShowMaster((v) => !v)}
                    aria-label={showMaster ? 'Hide passphrase' : 'Show passphrase'}
                    className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-400 hover:text-white"
                  >
                    {showMaster ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                  </button>
                </div>

                <button
                  type="submit"
                  disabled={authBusy || resetBusy || !passphrase}
                  className="inline-flex w-full items-center justify-center gap-2 rounded-xl bg-emerald-600 px-4 py-3 text-sm font-semibold text-white transition hover:bg-emerald-500 disabled:opacity-50"
                >
                  <Unlock className="h-4 w-4" />
                  {authBusy ? 'Decrypting Vault…' : 'Unlock Password Vault'}
                </button>
              </form>

              <div className="mt-6 flex flex-wrap items-center justify-between gap-3 border-t border-slate-800/80 pt-4">
                {config?.recoverable ? (
                  <button
                    type="button"
                    disabled={authBusy || resetBusy}
                    onClick={() => void openNonDestructiveRecovery()}
                    className="text-xs font-medium text-indigo-300 transition hover:text-indigo-200 disabled:opacity-50"
                  >
                    Forgot Master Passphrase? Reset without losing passwords
                  </button>
                ) : (
                  <button
                    type="button"
                    disabled={authBusy || resetBusy}
                    onClick={() => {
                      setError(null);
                      clearRecoveryForms();
                      lockedModeRef.current = 'wipe';
                      setLockedMode('wipe');
                    }}
                    className="text-xs text-slate-400 transition hover:text-rose-300 disabled:opacity-50"
                  >
                    Forgot Master Passphrase? (Legacy vault wipe)
                  </button>
                )}
              </div>
            </>
          ) : lockedMode === 'recover' ? (
            /* Non-Destructive Master Passphrase Reset */
            <>
              <div className="flex items-center justify-between">
                <div className="flex h-12 w-12 items-center justify-center rounded-2xl border border-indigo-400/30 bg-indigo-500/15 text-indigo-300">
                  <ShieldCheck className="h-6 w-6" />
                </div>
                <span className="rounded-full border border-emerald-500/30 bg-emerald-500/10 px-3 py-1 text-[11px] font-medium text-emerald-300">
                  Keeps all {totalEntryCount} saved passwords
                </span>
              </div>

              <h3 className="mt-5 text-lg font-semibold text-white">
                Reset Master Passphrase
              </h3>
              <p className="mt-1 text-xs leading-relaxed text-slate-400">
                Verify your identity below to choose a new Master Passphrase. Your saved logins will{' '}
                <strong className="text-emerald-300">NOT be wiped</strong>.
              </p>

              {loadingRecoveryMeta || !recoveryMeta ? (
                <div className="mt-6 h-32 animate-pulse rounded-2xl bg-slate-900/70" />
              ) : (
                <form
                  autoComplete="off"
                  onSubmit={(e) => void handleNonDestructiveRecover(e)}
                  className="mt-5 space-y-4"
                >
                  <div className="rounded-xl border border-indigo-500/25 bg-indigo-500/[0.06] px-3.5 py-2.5">
                    <span className="block text-[10px] uppercase tracking-wider text-indigo-300">
                      Your Recovery Question
                    </span>
                    <p className="mt-0.5 text-sm font-medium text-white">
                      {recoveryMeta.recoveryQuestion}
                    </p>
                  </div>

                  <div>
                    <label
                      htmlFor="recover-answer"
                      className="mb-1.5 block text-xs font-medium text-slate-300"
                    >
                      Your Answer *
                    </label>
                    <input
                      id="recover-answer"
                      type={showRecoverSecrets ? 'text' : 'password'}
                      required
                      autoFocus
                      autoComplete="off"
                      data-1p-ignore="true"
                      data-lpignore="true"
                      value={recoverAnswer}
                      onChange={(e) => setRecoverAnswer(e.target.value)}
                      placeholder="Enter your secret answer"
                      className="w-full rounded-xl border border-slate-800 bg-slate-900 px-3.5 py-2.5 text-sm text-white placeholder-slate-500 outline-none focus:border-indigo-500"
                    />
                  </div>

                  {recoveryMeta.totpEnabled ? (
                    <div>
                      <label
                        htmlFor="recover-totp"
                        className="mb-1.5 flex items-center gap-1.5 text-xs font-medium text-slate-300"
                      >
                        <Smartphone className="h-3.5 w-3.5 text-emerald-300" />
                        Microsoft Authenticator 6-Digit Code *
                      </label>
                      <input
                        id="recover-totp"
                        type="text"
                        inputMode="numeric"
                        required
                        maxLength={12}
                        autoComplete="one-time-code"
                        value={recoverTotpCode}
                        onChange={(e) => setRecoverTotpCode(e.target.value)}
                        placeholder="000000"
                        className="w-44 rounded-xl border border-emerald-500/35 bg-slate-900 px-3.5 py-2.5 text-center font-mono text-sm tracking-[0.25em] text-white outline-none focus:border-emerald-400"
                      />
                    </div>
                  ) : null}

                  <div className="border-t border-slate-800 pt-4 space-y-3">
                    <div>
                      <div className="mb-1.5 flex items-center justify-between">
                        <label
                          htmlFor="recover-new-pw"
                          className="text-xs font-medium text-slate-300"
                        >
                          New Master Passphrase (min {MIN_MASTER_PASSPHRASE_LENGTH} chars) *
                        </label>
                        <button
                          type="button"
                          onClick={() => setShowRecoverSecrets((v) => !v)}
                          className="text-[11px] text-slate-400 hover:text-white"
                        >
                          {showRecoverSecrets ? 'Hide fields' : 'Show fields'}
                        </button>
                      </div>
                      <input
                        id="recover-new-pw"
                        type={showRecoverSecrets ? 'text' : 'password'}
                        required
                        minLength={MIN_MASTER_PASSPHRASE_LENGTH}
                        autoComplete="off"
                        data-1p-ignore="true"
                        data-lpignore="true"
                        value={recoverNewPassphrase}
                        onChange={(e) => setRecoverNewPassphrase(e.target.value)}
                        placeholder="Choose a new Master Passphrase"
                        className="w-full rounded-xl border border-slate-800 bg-slate-900 px-3.5 py-2.5 text-sm text-white placeholder-slate-500 outline-none focus:border-indigo-500"
                      />
                      {recoverNewPassphrase ? (
                        <div className="mt-1.5 flex items-center gap-2">
                          <div className="h-1.5 flex-1 overflow-hidden rounded-full bg-slate-800">
                            <div
                              className={`h-full rounded-full ${strengthBarColor(recoverStrength.score)}`}
                              style={{ width: `${Math.max(15, (recoverStrength.score / 4) * 100)}%` }}
                            />
                          </div>
                          <span className="text-[10px] text-slate-400">{recoverStrength.label}</span>
                        </div>
                      ) : null}
                    </div>

                    <div>
                      <label
                        htmlFor="recover-confirm-pw"
                        className="mb-1.5 block text-xs font-medium text-slate-300"
                      >
                        Confirm New Master Passphrase *
                      </label>
                      <input
                        id="recover-confirm-pw"
                        type={showRecoverSecrets ? 'text' : 'password'}
                        required
                        minLength={MIN_MASTER_PASSPHRASE_LENGTH}
                        autoComplete="off"
                        data-1p-ignore="true"
                        data-lpignore="true"
                        value={recoverConfirmPassphrase}
                        onChange={(e) => setRecoverConfirmPassphrase(e.target.value)}
                        placeholder="Re-enter new Master Passphrase"
                        className="w-full rounded-xl border border-slate-800 bg-slate-900 px-3.5 py-2.5 text-sm text-white placeholder-slate-500 outline-none focus:border-indigo-500"
                      />
                    </div>
                  </div>

                  <div className="flex items-center gap-2.5 pt-1">
                    <button
                      type="button"
                      disabled={authBusy}
                      onClick={() => {
                        setError(null);
                        clearRecoveryForms();
                        lockedModeRef.current = 'unlock';
                        setLockedMode('unlock');
                      }}
                      className="rounded-xl border border-slate-800 px-4 py-2.5 text-xs font-medium text-slate-300 hover:bg-slate-900 disabled:opacity-50"
                    >
                      Back
                    </button>
                    <button
                      type="submit"
                      disabled={authBusy}
                      className="flex-1 rounded-xl bg-indigo-600 px-4 py-2.5 text-sm font-semibold text-white transition hover:bg-indigo-500 disabled:opacity-50"
                    >
                      {authBusy ? 'Verifying & Resetting…' : 'Verify & Reset Master Passphrase'}
                    </button>
                  </div>
                </form>
              )}

              {/* Buried Emergency Escape Hatch (requires strict double confirmation) */}
              <div className="mt-6 border-t border-slate-800/80 pt-4 text-center">
                <button
                  type="button"
                  disabled={authBusy}
                  onClick={() => {
                    setError(null);
                    clearRecoveryForms();
                    lockedModeRef.current = 'wipe';
                    setLockedMode('wipe');
                  }}
                  className="text-[11px] text-slate-500 transition hover:text-rose-300"
                >
                  Lost both your recovery answer and authenticator? Emergency wipe &amp; start over
                </button>
              </div>
            </>
          ) : (
            /* Emergency Destructive Wipe with Strict Multi-Step Confirmation */
            <div className="space-y-4">
              <div className="flex items-start gap-3 rounded-2xl border border-rose-500/40 bg-rose-500/10 p-4">
                <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0 text-rose-400" />
                <div className="space-y-1 text-xs text-rose-200">
                  <h3 className="text-sm font-semibold text-white">
                    Emergency Vault Wipe (Permanent Deletion)
                  </h3>
                  <p className="leading-relaxed">
                    Only use this if you lost your Master Passphrase <strong>and</strong> cannot
                    complete your Recovery Question / Microsoft Authenticator verification. This will
                    permanently erase all{' '}
                    <strong>
                      {totalEntryCount} encrypted {totalEntryCount === 1 ? 'password' : 'passwords'}
                    </strong>
                    .
                  </p>
                </div>
              </div>

              <label className="flex cursor-pointer items-start gap-2.5 rounded-xl border border-rose-500/30 bg-black/40 p-3 text-xs text-slate-200">
                <input
                  type="checkbox"
                  checked={wipeAckChecked}
                  onChange={(e) => setWipeAckChecked(e.target.checked)}
                  className="mt-0.5 h-4 w-4 shrink-0 accent-rose-500"
                />
                <span>
                  I understand this will permanently delete all {totalEntryCount} saved passwords
                  and cannot be undone.
                </span>
              </label>

              <div>
                <label
                  htmlFor="confirm-wipe-text"
                  className="mb-1.5 block text-xs font-medium text-slate-300"
                >
                  Type <strong className="font-mono text-rose-300">RESET</strong> to confirm *
                </label>
                <input
                  id="confirm-wipe-text"
                  type="text"
                  autoComplete="off"
                  value={resetConfirmText}
                  onChange={(e) => setResetConfirmText(e.target.value)}
                  placeholder="Type RESET"
                  className="w-full rounded-xl border border-rose-500/40 bg-black/40 px-3.5 py-2.5 font-mono text-xs text-white outline-none focus:border-rose-400"
                />
              </div>

              <div className="flex items-center gap-2.5">
                <button
                  type="button"
                  disabled={resetBusy}
                  onClick={() => {
                    setError(null);
                    clearRecoveryForms();
                    const nextMode = config?.recoverable ? 'recover' : 'unlock';
                    lockedModeRef.current = nextMode;
                    setLockedMode(nextMode);
                  }}
                  className="rounded-xl border border-slate-800 px-4 py-2.5 text-xs font-medium text-slate-300 hover:bg-slate-900"
                >
                  Cancel
                </button>
                <button
                  type="button"
                  disabled={
                    resetBusy ||
                    authBusy ||
                    !wipeAckChecked ||
                    resetConfirmText.trim().toUpperCase() !== 'RESET'
                  }
                  onClick={() => void handleEmergencyWipeVault()}
                  className="flex-1 rounded-xl bg-rose-600 px-4 py-2.5 text-xs font-semibold text-white transition hover:bg-rose-500 disabled:cursor-not-allowed disabled:opacity-45"
                >
                  {resetBusy ? 'Wiping Vault…' : 'Permanently Wipe & Start Over'}
                </button>
              </div>
            </div>
          )}
        </div>
      ) : (
        /* STATE 3: Unlocked Password Manager */
        <div className="space-y-5">
          {/* Legacy v1 Vault Upgrade Banner */}
          {config && config.version === 1 ? (
            <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-amber-500/35 bg-amber-500/10 px-4 py-3 text-xs text-amber-100">
              <div className="space-y-0.5">
                <p className="font-semibold text-white">
                  Enable Non-Destructive Master Passphrase Reset
                </p>
                <p className="text-amber-200/85">
                  Upgrade your vault in one step to add a Favorite Person recovery question and
                  optional Microsoft Authenticator so you never lose saved passwords on reset.
                </p>
              </div>
              <button
                type="button"
                onClick={() => void openRecoverySettingsModal('upgrade')}
                className="shrink-0 rounded-xl bg-amber-500 px-3.5 py-2 text-xs font-semibold text-slate-950 transition hover:bg-amber-400"
              >
                Enable Recovery
              </button>
            </div>
          ) : null}

          {/* Search & Category Filter */}
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="relative min-w-[220px] flex-1">
              <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500" />
              <input
                type="search"
                autoComplete="off"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search Facebook, Google, email, website…"
                className="w-full rounded-xl border border-slate-800 bg-slate-900 py-2 pl-9 pr-3 text-xs text-white placeholder-slate-500 outline-none focus:border-indigo-500"
              />
            </div>

            <div className="flex flex-wrap gap-1.5">
              {CATEGORIES.map((cat) => (
                <button
                  key={cat.id}
                  type="button"
                  onClick={() => setCategoryFilter(cat.id)}
                  className={`rounded-lg px-3 py-1.5 text-xs font-medium transition ${
                    categoryFilter === cat.id
                      ? 'bg-slate-200 text-slate-950'
                      : 'bg-slate-900 text-slate-400 hover:bg-slate-800 hover:text-slate-200'
                  }`}
                >
                  {cat.label}
                </button>
              ))}
            </div>
          </div>

          {/* Entry Cards */}
          {filteredItems.length === 0 ? (
            <div className="flex flex-col items-center justify-center rounded-2xl border border-slate-800/80 bg-slate-900/30 py-16 text-center">
              <KeyRound className="mb-3 h-10 w-10 text-slate-600" />
              <p className="text-sm font-medium text-slate-300">
                {items.length === 0 ? 'No saved passwords yet' : 'No passwords match your search'}
              </p>
              <p className="mt-1 text-xs text-slate-500">
                {items.length === 0
                  ? 'Add your Facebook, Google, or work logins so you never forget them.'
                  : 'Try a different keyword or category filter.'}
              </p>
              {items.length === 0 ? (
                <button
                  type="button"
                  onClick={openAddModal}
                  className="mt-4 inline-flex items-center gap-1.5 rounded-xl bg-indigo-600 px-4 py-2 text-xs font-semibold text-white hover:bg-indigo-500"
                >
                  <Plus className="h-4 w-4" />
                  Add your first password
                </button>
              ) : null}
            </div>
          ) : (
            <div className="grid gap-4 md:grid-cols-2">
              {filteredItems.map((item) => {
                const isRevealed = revealedIds.has(item.id);
                const safeHref = sanitizeExternalHttpUrl(item.website);
                const isDeleting = confirmDeleteId === item.id;
                const isBusy = mutatingId === item.id;

                return (
                  <div
                    key={item.id}
                    className="flex flex-col justify-between rounded-2xl border border-slate-800 bg-slate-950/85 p-5 transition hover:border-slate-700"
                  >
                    <div>
                      <div className="flex items-start justify-between gap-3">
                        <div className="flex min-w-0 items-center gap-3">
                          <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-indigo-500/25 bg-indigo-500/15 text-sm font-bold uppercase text-indigo-200">
                            {(item.title.trim()[0] ?? '?').toUpperCase()}
                          </div>
                          <div className="min-w-0">
                            <div className="flex items-center gap-2">
                              <h3 className="truncate text-sm font-semibold text-white">
                                {item.title}
                              </h3>
                              <span
                                className={`shrink-0 rounded-full border px-2 py-0.5 text-[10px] font-medium capitalize ${categoryStyle(item.category)}`}
                              >
                                {item.category}
                              </span>
                            </div>
                            {safeHref ? (
                              <a
                                href={safeHref}
                                target="_blank"
                                rel="noopener noreferrer"
                                className="mt-0.5 inline-flex max-w-full items-center gap-1 truncate text-[11px] text-indigo-400 hover:text-indigo-300"
                              >
                                <span className="truncate">{item.website}</span>
                                <ExternalLink className="h-3 w-3 shrink-0" />
                              </a>
                            ) : item.website ? (
                              <p className="mt-0.5 truncate text-[11px] text-slate-500">
                                {item.website}
                              </p>
                            ) : null}
                          </div>
                        </div>

                        <div className="flex shrink-0 items-center gap-1">
                          {!item.decryptionError ? (
                            <button
                              type="button"
                              onClick={() => openEditModal(item)}
                              aria-label={`Edit ${item.title}`}
                              className="rounded-lg p-1.5 text-slate-400 transition hover:bg-slate-800 hover:text-white"
                            >
                              <Edit3 className="h-3.5 w-3.5" />
                            </button>
                          ) : null}
                          <button
                            type="button"
                            onClick={() => setConfirmDeleteId(isDeleting ? null : item.id)}
                            aria-label={`Delete ${item.title}`}
                            className="rounded-lg p-1.5 text-slate-400 transition hover:bg-rose-500/15 hover:text-rose-300"
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </button>
                        </div>
                      </div>

                      {!item.decryptionError ? (
                        <div className="mt-4 space-y-2.5">
                          <div className="flex items-center justify-between gap-2 rounded-xl border border-slate-800/90 bg-slate-900/60 px-3 py-2">
                            <div className="min-w-0">
                              <span className="block text-[10px] uppercase tracking-wider text-slate-500">
                                Email / Username
                              </span>
                              <p className="truncate text-xs text-slate-200">{item.username}</p>
                            </div>
                            <button
                              type="button"
                              onClick={() =>
                                void copyToClipboard(`user:${item.id}`, item.username, false)
                              }
                              className="inline-flex shrink-0 items-center gap-1 rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1 text-[11px] text-slate-300 hover:bg-slate-800 hover:text-white"
                            >
                              {copiedKey === `user:${item.id}` ? (
                                <>
                                  <Check className="h-3 w-3 text-emerald-400" />
                                  Copied
                                </>
                              ) : (
                                <>
                                  <Copy className="h-3 w-3" />
                                  Copy
                                </>
                              )}
                            </button>
                          </div>

                          <div className="flex items-center justify-between gap-2 rounded-xl border border-slate-800/90 bg-slate-900/60 px-3 py-2">
                            <div className="min-w-0 flex-1">
                              <span className="block text-[10px] uppercase tracking-wider text-slate-500">
                                Password
                              </span>
                              <p className="truncate font-mono text-xs text-white">
                                {isRevealed ? item.password : '••••••••••••••••'}
                              </p>
                            </div>
                            <div className="flex shrink-0 items-center gap-1">
                              <button
                                type="button"
                                onClick={() => toggleReveal(item.id)}
                                aria-label={isRevealed ? 'Hide password' : 'Show password'}
                                className="rounded-lg border border-slate-700 bg-slate-900 p-1.5 text-slate-300 hover:bg-slate-800 hover:text-white"
                              >
                                {isRevealed ? (
                                  <EyeOff className="h-3.5 w-3.5" />
                                ) : (
                                  <Eye className="h-3.5 w-3.5" />
                                )}
                              </button>
                              <button
                                type="button"
                                onClick={() =>
                                  void copyToClipboard(`pw:${item.id}`, item.password, true)
                                }
                                className="inline-flex items-center gap-1 rounded-lg border border-indigo-500/35 bg-indigo-500/15 px-2.5 py-1 text-[11px] font-medium text-indigo-200 hover:bg-indigo-500/25"
                              >
                                {copiedKey === `pw:${item.id}` ? (
                                  <>
                                    <Check className="h-3 w-3 text-emerald-400" />
                                    Copied (30s)
                                  </>
                                ) : (
                                  <>
                                    <Copy className="h-3 w-3" />
                                    Copy
                                  </>
                                )}
                              </button>
                            </div>
                          </div>

                          {item.notes ? (
                            <p className="rounded-xl border border-slate-800/70 bg-black/30 px-3 py-2 text-[11px] leading-relaxed text-slate-400">
                              {item.notes}
                            </p>
                          ) : null}
                        </div>
                      ) : null}
                    </div>

                    {isDeleting ? (
                      <div className="mt-4 flex items-center justify-between gap-2 rounded-xl border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs">
                        <span className="text-rose-200">Delete permanently?</span>
                        <div className="flex gap-1.5">
                          <button
                            type="button"
                            disabled={isBusy}
                            onClick={() => void handleDeleteEntry(item.id)}
                            className="rounded-lg bg-rose-600 px-2.5 py-1 text-xs font-semibold text-white hover:bg-rose-500 disabled:opacity-50"
                          >
                            {isBusy ? 'Deleting…' : 'Delete'}
                          </button>
                          <button
                            type="button"
                            onClick={() => setConfirmDeleteId(null)}
                            className="rounded-lg px-2 py-1 text-xs text-slate-300 hover:bg-slate-800"
                          >
                            Cancel
                          </button>
                        </div>
                      </div>
                    ) : null}
                  </div>
                );
              })}
            </div>
          )}
        </div>
      )}

      {/* Add / Edit Password Modal */}
      {modalOpen ? (
        <div
          role="dialog"
          aria-modal="true"
          aria-label={editingId ? 'Edit saved password' : 'Add new password'}
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-sm"
        >
          <div className="max-h-[90vh] w-full max-w-lg overflow-y-auto rounded-3xl border border-slate-800 bg-slate-950 p-6 shadow-2xl">
            <div className="flex items-center justify-between">
              <h3 className="text-base font-semibold text-white">
                {editingId ? 'Edit Encrypted Login' : 'Save New Password'}
              </h3>
              <button
                type="button"
                onClick={closeModal}
                aria-label="Close modal"
                className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-800 hover:text-white"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            {error ? (
              <div
                role="alert"
                className="mt-4 rounded-xl border border-rose-500/40 bg-rose-500/10 px-3.5 py-2.5 text-xs text-rose-200"
              >
                {error}
              </div>
            ) : null}

            {!editingId ? (
              <div className="mt-4 flex flex-wrap items-center gap-1.5">
                <span className="mr-1 text-[11px] text-slate-500">Quick fill:</span>
                {QUICK_PRESETS.map((p) => (
                  <button
                    key={p.title}
                    type="button"
                    onClick={() =>
                      setForm((prev) => ({
                        ...prev,
                        title: p.title,
                        website: p.website,
                        category: p.category,
                      }))
                    }
                    className="rounded-lg border border-slate-800 bg-slate-900 px-2.5 py-1 text-[11px] text-slate-300 hover:border-indigo-500/40 hover:text-white"
                  >
                    {p.title}
                  </button>
                ))}
              </div>
            ) : null}

            <form
              autoComplete="off"
              onSubmit={(e) => void handleSaveEntry(e)}
              className="mt-5 space-y-4"
            >
              <div className="grid gap-3 sm:grid-cols-2">
                <div>
                  <label className="mb-1 block text-xs font-medium text-slate-300" htmlFor="pw-title">
                    Account / App Name *
                  </label>
                  <input
                    id="pw-title"
                    type="text"
                    required
                    maxLength={120}
                    autoComplete="off"
                    value={form.title}
                    onChange={(e) => setForm((prev) => ({ ...prev, title: e.target.value }))}
                    placeholder="e.g. Facebook, Google"
                    className="w-full rounded-xl border border-slate-800 bg-slate-900 px-3 py-2 text-xs text-white placeholder-slate-500 outline-none focus:border-indigo-500"
                  />
                </div>
                <div>
                  <label
                    className="mb-1 block text-xs font-medium text-slate-300"
                    htmlFor="pw-category"
                  >
                    Category
                  </label>
                  <select
                    id="pw-category"
                    value={form.category}
                    onChange={(e) =>
                      setForm((prev) => ({
                        ...prev,
                        category: e.target.value as PasswordCategory,
                      }))
                    }
                    className="w-full rounded-xl border border-slate-800 bg-slate-900 px-3 py-2 text-xs text-white outline-none focus:border-indigo-500"
                  >
                    <option value="social">Social</option>
                    <option value="email">Email</option>
                    <option value="finance">Finance</option>
                    <option value="work">Work</option>
                    <option value="other">Other</option>
                  </select>
                </div>
              </div>

              <div>
                <label className="mb-1 block text-xs font-medium text-slate-300" htmlFor="pw-site">
                  Website URL (optional)
                </label>
                <input
                  id="pw-site"
                  type="text"
                  maxLength={300}
                  autoComplete="off"
                  value={form.website}
                  onChange={(e) => setForm((prev) => ({ ...prev, website: e.target.value }))}
                  placeholder="https://facebook.com"
                  className="w-full rounded-xl border border-slate-800 bg-slate-900 px-3 py-2 text-xs text-white placeholder-slate-500 outline-none focus:border-indigo-500"
                />
              </div>

              <div>
                <label className="mb-1 block text-xs font-medium text-slate-300" htmlFor="pw-user">
                  Email or Username *
                </label>
                <input
                  id="pw-user"
                  type="text"
                  required
                  maxLength={200}
                  autoComplete="off"
                  data-1p-ignore="true"
                  data-lpignore="true"
                  value={form.username}
                  onChange={(e) => setForm((prev) => ({ ...prev, username: e.target.value }))}
                  placeholder="you@gmail.com"
                  className="w-full rounded-xl border border-slate-800 bg-slate-900 px-3 py-2 text-xs text-white placeholder-slate-500 outline-none focus:border-indigo-500"
                />
              </div>

              <div>
                <div className="mb-1 flex items-center justify-between">
                  <label className="text-xs font-medium text-slate-300" htmlFor="pw-secret">
                    Password *
                  </label>
                  <button
                    type="button"
                    onClick={() => {
                      setShowGenerator((v) => !v);
                      if (!showGenerator && !form.password) handleGeneratePassword();
                    }}
                    className="inline-flex items-center gap-1 text-[11px] font-medium text-indigo-400 hover:text-indigo-300"
                  >
                    <Sparkles className="h-3 w-3" />
                    {showGenerator ? 'Hide Generator' : 'Generate Strong Password'}
                  </button>
                </div>

                <div className="relative">
                  <input
                    id="pw-secret"
                    type={showFormPw ? 'text' : 'password'}
                    required
                    maxLength={512}
                    autoComplete="off"
                    data-1p-ignore="true"
                    data-lpignore="true"
                    value={form.password}
                    onChange={(e) => setForm((prev) => ({ ...prev, password: e.target.value }))}
                    placeholder="Enter or generate password"
                    className="w-full rounded-xl border border-slate-800 bg-slate-900 py-2 pl-3 pr-10 font-mono text-xs text-white placeholder-slate-500 outline-none focus:border-indigo-500"
                  />
                  <button
                    type="button"
                    onClick={() => setShowFormPw((v) => !v)}
                    aria-label={showFormPw ? 'Hide password' : 'Show password'}
                    className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-400 hover:text-white"
                  >
                    {showFormPw ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                  </button>
                </div>

                {form.password ? (
                  <div className="mt-2 flex items-center gap-2">
                    <div className="h-1.5 flex-1 overflow-hidden rounded-full bg-slate-800">
                      <div
                        className={`h-full rounded-full ${strengthBarColor(formStrength.score)}`}
                        style={{ width: `${Math.max(15, (formStrength.score / 4) * 100)}%` }}
                      />
                    </div>
                    <span className="text-[10px] text-slate-400">{formStrength.label}</span>
                  </div>
                ) : null}

                {showGenerator ? (
                  <div className="mt-3 space-y-3 rounded-xl border border-indigo-500/25 bg-indigo-500/[0.06] p-3">
                    <div className="flex items-center justify-between text-[11px]">
                      <span className="text-slate-300">Length: {genLength} chars</span>
                      <button
                        type="button"
                        onClick={handleGeneratePassword}
                        className="inline-flex items-center gap-1 rounded-lg bg-indigo-600 px-2.5 py-1 font-medium text-white hover:bg-indigo-500"
                      >
                        <RefreshCw className="h-3 w-3" />
                        Regenerate
                      </button>
                    </div>
                    <input
                      type="range"
                      min={12}
                      max={40}
                      value={genLength}
                      onChange={(e) => setGenLength(Number(e.target.value))}
                      className="w-full accent-indigo-500"
                    />
                    <div className="flex flex-wrap gap-3 text-[11px] text-slate-300">
                      <label className="flex items-center gap-1.5">
                        <input
                          type="checkbox"
                          checked={genUpper}
                          onChange={(e) => setGenUpper(e.target.checked)}
                          className="accent-indigo-500"
                        />
                        A–Z
                      </label>
                      <label className="flex items-center gap-1.5">
                        <input
                          type="checkbox"
                          checked={genLower}
                          onChange={(e) => setGenLower(e.target.checked)}
                          className="accent-indigo-500"
                        />
                        a–z
                      </label>
                      <label className="flex items-center gap-1.5">
                        <input
                          type="checkbox"
                          checked={genNumbers}
                          onChange={(e) => setGenNumbers(e.target.checked)}
                          className="accent-indigo-500"
                        />
                        0–9
                      </label>
                      <label className="flex items-center gap-1.5">
                        <input
                          type="checkbox"
                          checked={genSymbols}
                          onChange={(e) => setGenSymbols(e.target.checked)}
                          className="accent-indigo-500"
                        />
                        Symbols
                      </label>
                    </div>
                  </div>
                ) : null}
              </div>

              <div>
                <label className="mb-1 block text-xs font-medium text-slate-300" htmlFor="pw-notes">
                  Notes (optional, also encrypted)
                </label>
                <textarea
                  id="pw-notes"
                  rows={2}
                  maxLength={2000}
                  value={form.notes}
                  onChange={(e) => setForm((prev) => ({ ...prev, notes: e.target.value }))}
                  placeholder="Security hints, recovery notes…"
                  className="w-full rounded-xl border border-slate-800 bg-slate-900 px-3 py-2 text-xs text-white placeholder-slate-500 outline-none focus:border-indigo-500"
                />
              </div>

              <div className="flex items-center justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={closeModal}
                  className="rounded-xl border border-slate-800 px-4 py-2 text-xs font-medium text-slate-300 hover:bg-slate-900"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={savingEntry}
                  className="rounded-xl bg-indigo-600 px-5 py-2 text-xs font-semibold text-white transition hover:bg-indigo-500 disabled:opacity-50"
                >
                  {savingEntry ? 'Encrypting & Saving…' : editingId ? 'Save Changes' : 'Encrypt & Save'}
                </button>
              </div>
            </form>
          </div>
        </div>
      ) : null}

      {/* Recovery Settings / Legacy v1 Upgrade Modal */}
      {settingsModalMode !== 'closed' ? (
        <div
          role="dialog"
          aria-modal="true"
          aria-label="Password Vault Recovery Settings"
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-sm"
        >
          <div className="max-h-[90vh] w-full max-w-lg overflow-y-auto rounded-3xl border border-slate-800 bg-slate-950 p-6 shadow-2xl">
            <div className="flex items-center justify-between">
              <h3 className="text-base font-semibold text-white">
                {settingsModalMode === 'upgrade'
                  ? 'Enable Non-Destructive Vault Recovery'
                  : 'Recovery Question & Microsoft Authenticator'}
              </h3>
              <button
                type="button"
                onClick={closeSettingsModal}
                aria-label="Close settings"
                className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-800 hover:text-white"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            {error ? (
              <div
                role="alert"
                className="mt-4 space-y-2 rounded-xl border border-rose-500/40 bg-rose-500/10 px-3.5 py-2.5 text-xs text-rose-200"
              >
                <p>{error}</p>
                {settingsSessionExpired ? (
                  <button
                    type="button"
                    onClick={() =>
                      void openRecoverySettingsModal(
                        settingsModalMode === 'upgrade' ? 'upgrade' : 'update_recovery'
                      )
                    }
                    className="inline-flex items-center gap-1 rounded-lg bg-rose-600 px-2.5 py-1 text-[11px] font-semibold text-white hover:bg-rose-500"
                  >
                    <RefreshCw className="h-3 w-3" />
                    Refresh Enrollment Session
                  </button>
                ) : null}
              </div>
            ) : null}

            {!settingsEnrollment ? (
              <div className="mt-5 h-32 animate-pulse rounded-2xl bg-slate-900/70" />
            ) : (
              <form
                autoComplete="off"
                onSubmit={(e) => void handleSaveRecoverySettingsOrUpgrade(e)}
                className="mt-4 space-y-4"
              >
                <div>
                  <label
                    htmlFor="settings-cur-pw"
                    className="mb-1 block text-xs font-medium text-slate-300"
                  >
                    Confirm Current Master Passphrase *
                  </label>
                  <input
                    id="settings-cur-pw"
                    type="password"
                    required
                    autoComplete="off"
                    data-1p-ignore="true"
                    data-lpignore="true"
                    value={settingsCurrentPass}
                    onChange={(e) => setSettingsCurrentPass(e.target.value)}
                    placeholder="Enter your current Master Passphrase"
                    className="w-full rounded-xl border border-slate-800 bg-slate-900 px-3 py-2 text-xs text-white placeholder-slate-500 outline-none focus:border-indigo-500"
                  />
                </div>

                {settingsModalMode === 'update_recovery' && config?.totpEnabled ? (
                  <div>
                    <label
                      htmlFor="settings-cur-totp"
                      className="mb-1 flex items-center gap-1.5 text-xs font-medium text-slate-300"
                    >
                      <Smartphone className="h-3.5 w-3.5 text-amber-300" />
                      Current Microsoft Authenticator 6-Digit Code *
                    </label>
                    <input
                      id="settings-cur-totp"
                      type="text"
                      inputMode="numeric"
                      required
                      maxLength={12}
                      autoComplete="one-time-code"
                      value={settingsCurrentTotp}
                      onChange={(e) => setSettingsCurrentTotp(e.target.value)}
                      placeholder="000000"
                      className="w-40 rounded-xl border border-amber-500/35 bg-slate-900 px-3 py-2 text-center font-mono text-sm tracking-[0.25em] text-white outline-none focus:border-amber-400"
                    />
                  </div>
                ) : null}

                <div>
                  <label
                    htmlFor="settings-question"
                    className="mb-1 block text-xs font-medium text-slate-300"
                  >
                    Personal Recovery Question *
                  </label>
                  <div className="mb-2 flex flex-wrap gap-1.5">
                    {RECOVERY_QUESTION_PRESETS.map((q) => (
                      <button
                        key={q}
                        type="button"
                        onClick={() => setSettingsQuestion(q)}
                        className={`rounded-lg border px-2 py-1 text-[11px] transition ${
                          settingsQuestion === q
                            ? 'border-indigo-400/50 bg-indigo-500/20 text-indigo-200'
                            : 'border-slate-800 bg-slate-900 text-slate-400 hover:text-slate-200'
                        }`}
                      >
                        {q}
                      </button>
                    ))}
                  </div>
                  <input
                    id="settings-question"
                    type="text"
                    required
                    minLength={5}
                    maxLength={160}
                    value={settingsQuestion}
                    onChange={(e) => setSettingsQuestion(e.target.value)}
                    className="w-full rounded-xl border border-slate-800 bg-slate-900 px-3 py-2 text-xs text-white outline-none focus:border-indigo-500"
                  />
                </div>

                <div>
                  <label
                    htmlFor="settings-answer"
                    className="mb-1 block text-xs font-medium text-slate-300"
                  >
                    Secret Recovery Answer *
                  </label>
                  <input
                    id="settings-answer"
                    type="password"
                    required
                    minLength={MIN_RECOVERY_ANSWER_LENGTH}
                    maxLength={200}
                    autoComplete="off"
                    data-1p-ignore="true"
                    data-lpignore="true"
                    value={settingsAnswer}
                    onChange={(e) => setSettingsAnswer(e.target.value)}
                    placeholder="Enter your recovery answer"
                    className="w-full rounded-xl border border-slate-800 bg-slate-900 px-3 py-2 text-xs text-white placeholder-slate-500 outline-none focus:border-indigo-500"
                  />
                </div>

                <div className="space-y-3 rounded-2xl border border-emerald-500/25 bg-emerald-500/[0.04] p-3.5">
                  <div className="flex items-center justify-between gap-2">
                    <span className="flex items-center gap-1.5 text-xs font-semibold text-white">
                      <Smartphone className="h-4 w-4 text-emerald-300" />
                      Link Microsoft Authenticator (6-digit code)
                    </span>
                    <input
                      type="checkbox"
                      checked={settingsEnableTotp}
                      onChange={(e) => setSettingsEnableTotp(e.target.checked)}
                      className="h-4 w-4 accent-emerald-500"
                    />
                  </div>

                  {settingsEnableTotp ? (
                    <div className="space-y-3 border-t border-emerald-500/20 pt-3">
                      <div className="flex flex-col items-center gap-3 sm:flex-row sm:items-start">
                        <LocalQrCode
                          value={settingsEnrollment.otpauthUri}
                          size={144}
                          label="Microsoft Authenticator QR code"
                        />
                        <div className="min-w-0 flex-1 space-y-1.5 text-[11px] text-slate-400">
                          <p className="text-slate-200">
                            Scan in Microsoft Authenticator (+ → Other account):
                          </p>
                          <div className="flex items-center gap-1.5">
                            <code className="flex-1 truncate rounded-lg border border-slate-800 bg-black/50 px-2 py-1 font-mono text-[10px] text-emerald-300">
                              {settingsEnrollment.totpSecretBase32}
                            </code>
                            <button
                              type="button"
                              onClick={() =>
                                void copyToClipboard(
                                  'totp-settings',
                                  settingsEnrollment.totpSecretBase32,
                                  true
                                )
                              }
                              className="shrink-0 rounded-lg border border-slate-700 bg-slate-900 px-2 py-1 text-[10px] text-slate-200 hover:bg-slate-800"
                            >
                              {copiedKey === 'totp-settings' ? 'Copied (30s)' : 'Copy'}
                            </button>
                          </div>
                        </div>
                      </div>

                      <div>
                        <label
                          htmlFor="settings-totp"
                          className="mb-1 block text-xs font-medium text-slate-200"
                        >
                          Enter 6-digit Microsoft Authenticator code *
                        </label>
                        <input
                          id="settings-totp"
                          type="text"
                          inputMode="numeric"
                          required={settingsEnableTotp}
                          maxLength={12}
                          autoComplete="one-time-code"
                          value={settingsTotpCode}
                          onChange={(e) => setSettingsTotpCode(e.target.value)}
                          placeholder="000000"
                          className="w-40 rounded-xl border border-emerald-500/35 bg-slate-950 px-3 py-2 text-center font-mono text-sm tracking-[0.25em] text-white outline-none focus:border-emerald-400"
                        />
                      </div>
                    </div>
                  ) : null}
                </div>

                <div className="flex items-center justify-end gap-2 pt-1">
                  <button
                    type="button"
                    onClick={closeSettingsModal}
                    className="rounded-xl border border-slate-800 px-4 py-2 text-xs font-medium text-slate-300 hover:bg-slate-900"
                  >
                    Cancel
                  </button>
                  <button
                    type="submit"
                    disabled={settingsBusy}
                    className="rounded-xl bg-emerald-600 px-5 py-2 text-xs font-semibold text-white transition hover:bg-emerald-500 disabled:opacity-50"
                  >
                    {settingsBusy
                      ? 'Saving…'
                      : settingsModalMode === 'upgrade'
                        ? 'Upgrade Vault & Save'
                        : 'Save Recovery Settings'}
                  </button>
                </div>
              </form>
            )}
          </div>
        </div>
      ) : null}
    </div>
  );
}
