'use client';

import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from 'react';
import { GoogleAuthProvider, reauthenticateWithPopup, type User } from 'firebase/auth';
import {
  AlertTriangle,
  ArrowLeft,
  ArrowRight,
  Check,
  CloudOff,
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
  UserPlus,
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
  isLikelyNetworkError,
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
import type { OfflinePasswordOutboxRecord } from '@/lib/offline-db';
import {
  applyOnlinePasswordMutationToCache,
  clearOfflinePasswordVaultForUser,
  discardPasswordOutboxItem,
  enqueueOfflinePasswordMutation,
  getMergedOfflinePasswordVault,
  listPasswordOutbox,
  mergeEncryptedVaultWithOutbox,
  readOfflinePasswordVaultCache,
  saveEncryptedPasswordVaultSnapshot,
  syncPasswordOutbox,
} from '@/lib/offline-passwords';
import {
  classifyAuthFailure,
  signOutAndWipeAll,
  subscribeOfflineBroadcast,
} from '@/lib/offline-session';
import {
  base64ToBytes,
  createVaultAccountId,
  decryptPasswordEntry,
  deriveRecoveryMaterial,
  encryptPasswordEntry,
  evaluatePasswordStrength,
  generateStrongPassword,
  getEntryAccounts,
  initializeVaultV2,
  MAX_ACCOUNT_LABEL_LENGTH,
  MAX_ACCOUNT_NOTES_LENGTH,
  MAX_ACCOUNTS_PER_ENTRY,
  MIN_MASTER_PASSPHRASE_LENGTH,
  MIN_RECOVERY_ANSWER_LENGTH,
  normalizeRecoveryAnswer,
  recoverAndRewrapVaultV2,
  recoverWithTotpAndRewrapVaultV2,
  rewrapRecoveryEnvelopeV2,
  sanitizeExternalHttpUrl,
  unlockVaultCrypto,
  type PasswordCategory,
  type PasswordEntryPayload,
  type VaultAccountCredential,
} from '@/lib/vault-crypto';
import { LocalQrCode } from './LocalQrCode';

interface DecryptedPasswordItem extends PasswordEntryPayload {
  id: string;
  accounts: VaultAccountCredential[];
  createdAt: string;
  updatedAt: string;
  serverIv?: string;
  decryptionError?: boolean;
}

interface ServiceCardFormState {
  title: string;
  website: string;
  notes: string;
  category: PasswordCategory;
  accounts: VaultAccountCredential[];
}

interface QuickAddAccountFormState {
  label: string;
  username: string;
  password: string;
  notes: string;
}

interface PendingServerEnrollment {
  enrollmentId: string;
  vaultId: string;
  recoveryPepper: string;
  totpWrapKey: string;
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

function createEmptyAccount(): VaultAccountCredential {
  return {
    id: createVaultAccountId(),
    label: '',
    username: '',
    password: '',
    notes: '',
  };
}

function createEmptyServiceForm(): ServiceCardFormState {
  return {
    title: '',
    website: '',
    notes: '',
    category: 'social',
    accounts: [createEmptyAccount()],
  };
}

const EMPTY_QUICK_ADD: QuickAddAccountFormState = {
  label: '',
  username: '',
  password: '',
  notes: '',
};

function accountMatchesQuery(acc: VaultAccountCredential, q: string): boolean {
  if (!q) return false;
  return (
    acc.username.toLowerCase().includes(q) ||
    acc.label.toLowerCase().includes(q) ||
    acc.notes.toLowerCase().includes(q)
  );
}

function resolveActiveAccount(
  item: DecryptedPasswordItem,
  activeAccountByEntry: Record<string, string>,
  searchQuery: string
): VaultAccountCredential {
  const accounts = item.accounts;
  const preferredId = activeAccountByEntry[item.id];
  const preferred = preferredId ? accounts.find((a) => a.id === preferredId) : undefined;
  const q = searchQuery.trim().toLowerCase();
  if (q) {
    if (preferred && accountMatchesQuery(preferred, q)) return preferred;
    const matched = accounts.find((a) => accountMatchesQuery(a, q));
    if (matched) return matched;
  }
  return preferred ?? accounts[0]!;
}

function extractNormalizedHost(rawUrl: string): string | null {
  const safe = sanitizeExternalHttpUrl(rawUrl);
  if (!safe) return null;
  try {
    return new URL(safe).hostname.replace(/^www\./i, '').toLowerCase();
  } catch {
    return null;
  }
}

async function reauthWithGoogle(user: User): Promise<void> {
  const provider = new GoogleAuthProvider();
  provider.setCustomParameters({ prompt: 'select_account' });
  await reauthenticateWithPopup(user, provider);
}

export interface PasswordVaultProps {
  user: User;
  isOnline?: boolean;
  onTriggerSync?: () => void;
}

export function PasswordVault({
  user,
  isOnline = true,
  onTriggerSync,
}: PasswordVaultProps) {
  const [loading, setLoading] = useState(true);
  const [loadFailed, setLoadFailed] = useState(false);
  const [configured, setConfigured] = useState(false);
  const [config, setConfig] = useState<PublicVaultConfig | null>(null);
  const [totalEntryCount, setTotalEntryCount] = useState(0);
  const [hasOfflineCache, setHasOfflineCache] = useState(false);
  const [outboxMap, setOutboxMap] = useState<Map<string, OfflinePasswordOutboxRecord>>(
    () => new Map()
  );
  const [conflictOps, setConflictOps] = useState<OfflinePasswordOutboxRecord[]>([]);
  const [failedOps, setFailedOps] = useState<OfflinePasswordOutboxRecord[]>([]);
  const [resolvingConflictId, setResolvingConflictId] = useState<string | null>(null);

  // Strictly in-memory non-extractable AES-256-GCM key (DEK for v2, derived key for legacy v1)
  const [vaultKey, setVaultKey] = useState<CryptoKey | null>(null);
  const [items, setItems] = useState<DecryptedPasswordItem[]>([]);

  // Setup (2-Step) & Unlock state
  const [setupStep, setSetupStep] = useState<1 | 2>(1);
  const [passphrase, setPassphrase] = useState('');
  const [confirmPassphrase, setConfirmPassphrase] = useState('');
  const [showMaster, setShowMaster] = useState(false);
  const [enableQuestion, setEnableQuestion] = useState(true);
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
  const [recoverMethod, setRecoverMethod] = useState<'question' | 'totp'>('question');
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
  const [settingsEnableQuestion, setSettingsEnableQuestion] = useState(true);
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
  const [activeAccountByEntry, setActiveAccountByEntry] = useState<Record<string, string>>({});
  const [revealedIds, setRevealedIds] = useState<Set<string>>(new Set());
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);
  const [mutatingId, setMutatingId] = useState<string | null>(null);

  // Add / Edit Service Card Modal state
  const [modalOpen, setModalOpen] = useState(false);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [form, setForm] = useState<ServiceCardFormState>(() => createEmptyServiceForm());
  const [revealedFormAccountIds, setRevealedFormAccountIds] = useState<Set<string>>(new Set());
  const [generatorAccountId, setGeneratorAccountId] = useState<string | null>(null);
  const [confirmRemoveAccountId, setConfirmRemoveAccountId] = useState<string | null>(null);
  const [genLength, setGenLength] = useState(20);
  const [genUpper, setGenUpper] = useState(true);
  const [genLower, setGenLower] = useState(true);
  const [genNumbers, setGenNumbers] = useState(true);
  const [genSymbols, setGenSymbols] = useState(true);
  const [savingEntry, setSavingEntry] = useState(false);

  // Quick "Add Account to existing Service" Modal state
  const [quickAddTargetId, setQuickAddTargetId] = useState<string | null>(null);
  const [quickAddForm, setQuickAddForm] = useState<QuickAddAccountFormState>(EMPTY_QUICK_ADD);
  const [quickAddShowPw, setQuickAddShowPw] = useState(false);
  const [quickAddShowGen, setQuickAddShowGen] = useState(false);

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
    setForm(createEmptyServiceForm());
    setRevealedFormAccountIds(new Set());
    setGeneratorAccountId(null);
    setConfirmRemoveAccountId(null);
    setError(null);
  }, []);

  const closeQuickAddModal = useCallback(() => {
    setQuickAddTargetId(null);
    setQuickAddForm(EMPTY_QUICK_ADD);
    setQuickAddShowPw(false);
    setQuickAddShowGen(false);
    setError(null);
  }, []);

  const closeSettingsModal = useCallback(() => {
    settingsModalOpenRef.current = false;
    setSettingsModalMode('closed');
    setSettingsCurrentPass('');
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
      setActiveAccountByEntry({});
      setRevealedIds(new Set());
      setCopiedKey(null);
      setModalOpen(false);
      setEditingId(null);
      setForm(createEmptyServiceForm());
      setRevealedFormAccountIds(new Set());
      setGeneratorAccountId(null);
      setConfirmRemoveAccountId(null);
      setQuickAddTargetId(null);
      setQuickAddForm(EMPTY_QUICK_ADD);
      setQuickAddShowPw(false);
      setQuickAddShowGen(false);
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

  const refreshOutboxAndCacheState = useCallback(async () => {
    const [cache, outbox] = await Promise.all([
      readOfflinePasswordVaultCache(user.uid),
      listPasswordOutbox(user.uid),
    ]);
    if (!mountedRef.current) return { cache, outbox };
    setHasOfflineCache(Boolean(cache && cache.configured));
    const map = new Map<string, OfflinePasswordOutboxRecord>();
    const conflicts: OfflinePasswordOutboxRecord[] = [];
    const failed: OfflinePasswordOutboxRecord[] = [];
    for (const op of outbox) {
      map.set(op.entryId, op);
      if (op.syncStatus === 'conflict') conflicts.push(op);
      else if (op.syncStatus === 'failed') failed.push(op);
    }
    setOutboxMap(map);
    setConflictOps(conflicts);
    setFailedOps(failed);
    return { cache, outbox };
  }, [user.uid]);

  const loadMetadata = useCallback(async () => {
    setLoading(true);
    setLoadFailed(false);
    setError(null);

    const loadFromOfflineFallback = async (fallbackErr?: unknown) => {
      const merged = await getMergedOfflinePasswordVault(user.uid);
      if (!mountedRef.current) return;
      setOutboxMap(merged.outboxByEntryId);
      setConflictOps(merged.conflictOps);
      setFailedOps(merged.failedOps);
      setHasOfflineCache(Boolean(merged.configured && merged.config));
      if (merged.configured && merged.config) {
        setConfigured(true);
        setConfig(merged.config);
        setTotalEntryCount(merged.totalCount);
        setLoadFailed(false);
        setError(null);
      } else {
        setLoadFailed(true);
        setError(
          !isOnline || isLikelyNetworkError(fallbackErr)
            ? 'You are offline and your Password Vault is not cached on this device yet. Connect once and unlock your Password Vault to enable offline access.'
            : fallbackErr instanceof Error
              ? fallbackErr.message
              : 'Failed to load encrypted password vault'
        );
      }
    };

    if (!isOnline) {
      try {
        await loadFromOfflineFallback();
      } finally {
        if (mountedRef.current) setLoading(false);
      }
      return;
    }

    try {
      const res = await fetchPasswordVault(user, { limit: 0 });
      if (!mountedRef.current) return;
      setConfigured(res.configured);
      setConfig(res.config);
      setTotalEntryCount(res.totalCount);
      setLoadFailed(false);
      await refreshOutboxAndCacheState();
    } catch (err) {
      if (!mountedRef.current) return;
      if (classifyAuthFailure(err) === 'hard_auth_rejected') {
        await signOutAndWipeAll('Your session expired or was revoked.');
        return;
      }
      if (isLikelyNetworkError(err)) {
        await loadFromOfflineFallback(err);
      } else {
        setLoadFailed(true);
        setError(err instanceof Error ? err.message : 'Failed to load encrypted password vault');
      }
    } finally {
      if (mountedRef.current) setLoading(false);
    }
  }, [user, isOnline, refreshOutboxAndCacheState]);

  useEffect(() => {
    mountedRef.current = true;
    let cancelled = false;

    void Promise.resolve().then(() => {
      if (!cancelled && mountedRef.current) {
        void loadMetadata();
      }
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
  }, [loadMetadata]);

  const decryptAll = useCallback(
    async (
      key: CryptoKey,
      vaultId: string,
      rawEntries: PublicEncryptedPasswordEntry[],
      serverIvById?: Map<string, string>
    ): Promise<DecryptedPasswordItem[]> => {
      return Promise.all(
        rawEntries.map(async (entry) => {
          try {
            const payload = await decryptPasswordEntry(key, { userId: user.uid, vaultId }, entry);
            const accounts = getEntryAccounts(payload);
            return {
              id: entry.id,
              ...payload,
              accounts,
              createdAt: entry.createdAt,
              updatedAt: entry.updatedAt,
              serverIv: serverIvById?.get(entry.id) ?? entry.iv,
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
              accounts: [{ id: 'error', label: '', username: '', password: '', notes: '' }],
              createdAt: entry.createdAt,
              updatedAt: entry.updatedAt,
              serverIv: serverIvById?.get(entry.id) ?? entry.iv,
              decryptionError: true,
            };
          }
        })
      );
    },
    [user.uid]
  );

  // Synchronous cross-tab lock on sign-out/revocation AND live offline outbox updates
  useEffect(() => {
    return subscribeOfflineBroadcast((msg) => {
      if (msg.type === 'LOCK_AND_WIPE') {
        lockVault(msg.reason ?? 'Password Vault locked.');
        return;
      }
      if (msg.type === 'PASSWORD_OFFLINE_UPDATED' && msg.userId === user.uid) {
        void (async () => {
          const [cache, outbox] = await Promise.all([
            readOfflinePasswordVaultCache(user.uid),
            listPasswordOutbox(user.uid),
          ]);
          const merged = mergeEncryptedVaultWithOutbox(cache, outbox);
          if (!mountedRef.current) return;
          setHasOfflineCache(Boolean(merged.configured && merged.config));
          setOutboxMap(merged.outboxByEntryId);
          setConflictOps(merged.conflictOps);
          setFailedOps(merged.failedOps);

          // If unlocked in this tab and vault epoch still matches, refresh decrypted view from merged cache
          if (vaultKey && config && merged.configured && merged.config?.vaultId === config.vaultId) {
            const epoch = lockEpochRef.current;
            const serverIvById = new Map<string, string>();
            for (const e of cache?.entries ?? []) {
              serverIvById.set(e.id, e.iv);
            }
            const decrypted = await decryptAll(vaultKey, config.vaultId, merged.entries, serverIvById);
            if (!mountedRef.current || epoch !== lockEpochRef.current) return;
            setItems(decrypted);
            setTotalEntryCount(merged.totalCount);
          }
        })();
      }
    });
  }, [user.uid, lockVault, vaultKey, config, decryptAll]);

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
        totpWrapKey: init.totpWrapKey,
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

    if (!enableQuestion && !enableTotp) {
      setError(
        'Enable at least one recovery option (Personal Recovery Question or Microsoft Authenticator).'
      );
      return;
    }

    const trimmedQuestion = recoveryQuestion.trim();
    if (enableQuestion) {
      if (trimmedQuestion.length < 5 || trimmedQuestion.length > 160) {
        setError('Please enter a recovery question between 5 and 160 characters.');
        return;
      }
      if (normalizeRecoveryAnswer(recoveryAnswer).length < MIN_RECOVERY_ANSWER_LENGTH) {
        setError(`Please enter a recovery answer (at least ${MIN_RECOVERY_ANSWER_LENGTH} characters).`);
        return;
      }
    }
    const cleanTotp = totpCode.replace(/[\s-]+/g, '');
    if (enableTotp && !/^\d{6}$/.test(cleanTotp)) {
      setError(
        'Enter the 6-digit code shown in Microsoft Authenticator (or uncheck Microsoft Authenticator if you only want to use your Recovery Question).'
      );
      return;
    }

    const epoch = lockEpochRef.current;
    authBusyRef.current = true;
    setAuthBusy(true);
    try {
      const { key, setup } = await initializeVaultV2({
        passphrase,
        enableQuestion,
        ...(enableQuestion
          ? {
              recoveryQuestion: trimmedQuestion,
              recoveryAnswer,
              recoveryPepper: enrollment.recoveryPepper,
            }
          : {}),
        enableTotp,
        ...(enableTotp ? { totpWrapKey: enrollment.totpWrapKey } : {}),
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
      await saveEncryptedPasswordVaultSnapshot({
        userId: user.uid,
        configured: true,
        config: saved.config,
        entries: [],
        totalCount: 0,
      });
      setHasOfflineCache(true);
      setPassphrase('');
      setConfirmPassphrase('');
      setRecoveryAnswer('');
      setTotpCode('');
      setEnrollment(null);
      setSetupStep(1);
      setShowMaster(false);
      setNotice(
        enableQuestion && enableTotp
          ? 'Encrypted Password Vault created! You can reset your Master Passphrase using EITHER your Recovery Question OR Microsoft Authenticator without losing saved passwords.'
          : enableTotp
            ? 'Encrypted Password Vault created with Microsoft Authenticator recovery! You can reset your Master Passphrase anytime without losing saved passwords.'
            : 'Encrypted Password Vault created with Recovery Question enabled! You can also add Microsoft Authenticator anytime from Recovery Options.'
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

    const unlockFromOfflineCache = async () => {
      const [cache, outbox] = await Promise.all([
        readOfflinePasswordVaultCache(user.uid),
        listPasswordOutbox(user.uid),
      ]);
      const merged = mergeEncryptedVaultWithOutbox(cache, outbox);
      if (!mountedRef.current || epoch !== lockEpochRef.current) return;
      if (!merged.configured || !merged.config) {
        setError(
          'Your Password Vault is not cached for offline use on this device yet. Connect to the internet once and unlock to enable offline access.'
        );
        return;
      }

      const key = await unlockVaultCrypto(passphrase, user.uid, merged.config);
      if (!mountedRef.current || epoch !== lockEpochRef.current) return;

      const serverIvById = new Map<string, string>();
      for (const entry of cache?.entries ?? []) {
        serverIvById.set(entry.id, entry.iv);
      }

      const decrypted = await decryptAll(key, merged.config.vaultId, merged.entries, serverIvById);
      if (!mountedRef.current || epoch !== lockEpochRef.current) return;

      setConfigured(true);
      setConfig(merged.config);
      setTotalEntryCount(merged.totalCount);
      setHasOfflineCache(true);
      setOutboxMap(merged.outboxByEntryId);
      setConflictOps(merged.conflictOps);
      setFailedOps(merged.failedOps);
      setVaultKey(key);
      setItems(decrypted);
      setPassphrase('');
      setShowMaster(false);
      setNotice(
        'Unlocked locally in Offline Mode. You can view, add, edit, and delete passwords—changes remain AES-256-GCM encrypted and sync automatically when online.'
      );
    };

    try {
      if (!isOnline || (typeof navigator !== 'undefined' && !navigator.onLine)) {
        await unlockFromOfflineCache();
        return;
      }

      // Drain any pending offline password mutations FIRST so fresh server pull never clobbers them
      const existingOutbox = await listPasswordOutbox(user.uid);
      if (existingOutbox.some((op) => op.syncStatus === 'pending' || op.syncStatus === 'syncing')) {
        const syncRes = await syncPasswordOutbox(user);
        if (syncRes.abortedForAuth) return;
      }

      const firstPage = await fetchPasswordVault(user, { limit: 100 });
      if (!mountedRef.current || epoch !== lockEpochRef.current) return;

      if (!firstPage.configured || !firstPage.config) {
        await clearOfflinePasswordVaultForUser(user.uid);
        setConfigured(false);
        setConfig(null);
        setHasOfflineCache(false);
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

      // Save strictly ciphertext-only snapshot for uniform offline Password Vault access
      const remainingOutbox = await listPasswordOutbox(user.uid);
      const hasQuarantined = remainingOutbox.some((o) => Boolean(o.quarantinedConfig));
      if (!hasQuarantined) {
        await saveEncryptedPasswordVaultSnapshot({
          userId: user.uid,
          configured: true,
          config: activeConfig,
          entries: allEncrypted,
          totalCount: firstPage.totalCount,
        });
      }

      const serverSnapshot = {
        userId: user.uid,
        configured: true,
        config: activeConfig,
        entries: allEncrypted,
        totalCount: firstPage.totalCount,
        syncedAt: Date.now(),
      };
      const merged = mergeEncryptedVaultWithOutbox(serverSnapshot, remainingOutbox);
      const serverIvById = new Map<string, string>();
      for (const entry of allEncrypted) {
        serverIvById.set(entry.id, entry.iv);
      }

      const decrypted = await decryptAll(key, activeConfig.vaultId, merged.entries, serverIvById);
      if (!mountedRef.current || epoch !== lockEpochRef.current) return;

      setConfigured(true);
      setConfig(activeConfig);
      setTotalEntryCount(merged.totalCount);
      setHasOfflineCache(true);
      setOutboxMap(merged.outboxByEntryId);
      setConflictOps(merged.conflictOps);
      setFailedOps(merged.failedOps);
      setVaultKey(key);
      setItems(decrypted);
      setPassphrase('');
      setShowMaster(false);
    } catch (err) {
      if (!mountedRef.current || epoch !== lockEpochRef.current) return;
      if (classifyAuthFailure(err) === 'hard_auth_rejected') {
        await signOutAndWipeAll('Your session expired or was revoked.');
        return;
      }
      if (isLikelyNetworkError(err)) {
        try {
          await unlockFromOfflineCache();
          return;
        } catch (offlineErr) {
          if (!mountedRef.current || epoch !== lockEpochRef.current) return;
          setError(offlineErr instanceof Error ? offlineErr.message : 'Incorrect master passphrase');
          return;
        }
      }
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
      } else if (meta.questionRecoveryAvailable) {
        setRecoverMethod('question');
      } else if (meta.totpRecoveryAvailable) {
        setRecoverMethod('totp');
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

  // Non-Destructive Master Passphrase Reset via EITHER Recovery Question OR Microsoft Authenticator
  async function handleNonDestructiveRecover(e: FormEvent) {
    e.preventDefault();
    if (authBusyRef.current || !recoveryMeta?.recoverable || !recoveryMeta.vaultId) {
      return;
    }

    setError(null);
    setNotice(null);

    const activeMethod: 'question' | 'totp' =
      recoverMethod === 'totp' && recoveryMeta.totpRecoveryAvailable
        ? 'totp'
        : recoveryMeta.questionRecoveryAvailable
          ? 'question'
          : 'totp';

    const cleanTotp = recoverTotpCode.replace(/[\s-]+/g, '');
    if (activeMethod === 'question') {
      if (!recoveryMeta.recoverySalt || !recoveryMeta.recoveryIterations) {
        setError('Recovery Question is not configured on this vault.');
        return;
      }
      if (normalizeRecoveryAnswer(recoverAnswer).length < MIN_RECOVERY_ANSWER_LENGTH) {
        setError('Please enter your recovery answer.');
        return;
      }
    } else {
      if (!recoveryMeta.totpRecoveryAvailable) {
        setError('Standalone Microsoft Authenticator recovery is not active on this vault.');
        return;
      }
      if (!/^\d{6}$/.test(cleanTotp)) {
        setError('Enter the 6-digit code from Microsoft Authenticator.');
        return;
      }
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
      let challengePayload:
        | { method: 'question'; proofHash: string }
        | { method: 'totp'; totpCode: string };

      if (activeMethod === 'question') {
        const recSalt = base64ToBytes(recoveryMeta.recoverySalt!);
        const material = await deriveRecoveryMaterial(
          recoverAnswer,
          recSalt,
          recoveryMeta.recoveryIterations!
        );
        clientWrapSecret = material.clientWrapSecret;
        challengePayload = { method: 'question', proofHash: material.proofHash };
      } else {
        challengePayload = { method: 'totp', totpCode: cleanTotp };
      }

      let forceFresh = false;
      let challengeRes;
      try {
        challengeRes = await submitPasswordRecoveryChallenge(user, challengePayload);
      } catch (err) {
        if (err instanceof ApiClientError && err.code === 'RECENT_AUTH_REQUIRED') {
          await reauthWithGoogle(user);
          forceFresh = true;
          challengeRes = await submitPasswordRecoveryChallenge(user, challengePayload, true);
        } else {
          throw err;
        }
      }

      if (!mountedRef.current || epoch !== lockEpochRef.current) return;

      const rewrapped =
        challengeRes.method === 'totp'
          ? await recoverWithTotpAndRewrapVaultV2({
              totpWrapKey: challengeRes.totpWrapKey,
              totpWrappedDek: challengeRes.totpWrappedDek,
              totpWrappedDekIv: challengeRes.totpWrappedDekIv,
              newPassphrase: recoverNewPassphrase,
              userId: user.uid,
              vaultId: challengeRes.vaultId,
            })
          : await recoverAndRewrapVaultV2({
              clientWrapSecret: clientWrapSecret!,
              recoveryPepper: challengeRes.recoveryPepper,
              recoveryWrappedDek: challengeRes.recoveryWrappedDek,
              recoveryWrappedDekIv: challengeRes.recoveryWrappedDekIv,
              newPassphrase: recoverNewPassphrase,
              userId: user.uid,
              vaultId: challengeRes.vaultId,
            });
      const { key, masterEnvelope } = rewrapped;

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

      // Reset is already committed on server; update config & offline cache immediately
      setConfigured(true);
      setConfig(completed.config);
      await applyOnlinePasswordMutationToCache({
        userId: user.uid,
        type: 'update_config',
        config: completed.config,
      });
      clearRecoveryForms();
      lockedModeRef.current = 'unlock';
      setLockedMode('unlock');

      try {
        const loaded = await loadAllEncryptedPages(completed.config.vaultId);
        await saveEncryptedPasswordVaultSnapshot({
          userId: user.uid,
          configured: true,
          config: completed.config,
          entries: loaded.entries,
          totalCount: loaded.totalCount,
        });
        const decrypted = await decryptAll(key, completed.config.vaultId, loaded.entries);
        if (!mountedRef.current || epoch !== lockEpochRef.current) return;
        setTotalEntryCount(loaded.totalCount);
        setHasOfflineCache(true);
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
      await clearOfflinePasswordVaultForUser(user.uid);
      setConfigured(false);
      setConfig(null);
      setHasOfflineCache(false);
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
    setSettingsEnableQuestion(mode === 'upgrade' ? true : Boolean(config.questionRecoveryAvailable || !config.totpEnabled));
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
        totpWrapKey: init.totpWrapKey,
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

    if (!settingsEnableQuestion && !settingsEnableTotp) {
      setError(
        'Enable at least one recovery option (Personal Recovery Question or Microsoft Authenticator).'
      );
      return;
    }

    const trimmedQuestion = settingsQuestion.trim();
    if (settingsEnableQuestion) {
      if (trimmedQuestion.length < 5 || trimmedQuestion.length > 160) {
        setError('Recovery question must be between 5 and 160 characters.');
        return;
      }
      if (normalizeRecoveryAnswer(settingsAnswer).length < MIN_RECOVERY_ANSWER_LENGTH) {
        setError(`Recovery answer must be at least ${MIN_RECOVERY_ANSWER_LENGTH} characters.`);
        return;
      }
    }
    if (settingsCurrentPass.length < MIN_MASTER_PASSPHRASE_LENGTH) {
      setError('Enter your current Master Passphrase to confirm this change.');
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
          enableQuestion: settingsEnableQuestion,
          ...(settingsEnableQuestion
            ? {
                newRecoveryQuestion: trimmedQuestion,
                newRecoveryAnswer: settingsAnswer,
                newRecoveryPepper: settingsEnrollment.recoveryPepper,
              }
            : {}),
          enableTotp: settingsEnableTotp,
          ...(settingsEnableTotp ? { newTotpWrapKey: settingsEnrollment.totpWrapKey } : {}),
          userId: user.uid,
        });

        const payload = {
          enrollmentId: settingsEnrollment.enrollmentId,
          vaultId: config.vaultId,
          ...recEnvelope,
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
        await applyOnlinePasswordMutationToCache({
          userId: user.uid,
          type: 'update_config',
          config: res.config,
        });
        closeSettingsModal();
        setNotice(
          settingsEnableQuestion && settingsEnableTotp
            ? 'Recovery options saved! You can now reset your Master Passphrase using EITHER your Recovery Question OR Microsoft Authenticator.'
            : settingsEnableTotp
              ? 'Microsoft Authenticator recovery saved!'
              : 'Personal Recovery Question updated!'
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
          enableQuestion: settingsEnableQuestion,
          ...(settingsEnableQuestion
            ? {
                recoveryQuestion: trimmedQuestion,
                recoveryAnswer: settingsAnswer,
                recoveryPepper: settingsEnrollment.recoveryPepper,
              }
            : {}),
          enableTotp: settingsEnableTotp,
          ...(settingsEnableTotp ? { totpWrapKey: settingsEnrollment.totpWrapKey } : {}),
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
                accounts: item.accounts,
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
        const refreshedAfterUpgrade = await loadAllEncryptedPages(res.config.vaultId).catch(
          () => null
        );
        if (refreshedAfterUpgrade) {
          await saveEncryptedPasswordVaultSnapshot({
            userId: user.uid,
            configured: true,
            config: res.config,
            entries: refreshedAfterUpgrade.entries,
            totalCount: refreshedAfterUpgrade.totalCount,
          });
        }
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

  const quickAddTarget = useMemo(
    () =>
      quickAddTargetId
        ? (items.find((it) => it.id === quickAddTargetId && !it.decryptionError) ?? null)
        : null,
    [items, quickAddTargetId]
  );

  const duplicateServiceMatch = useMemo(() => {
    if (!modalOpen || editingId) return null;
    const normalizedTitle = form.title.trim().toLowerCase();
    const normalizedHost = extractNormalizedHost(form.website);
    if (!normalizedTitle && !normalizedHost) return null;
    return (
      items.find((it) => {
        if (it.decryptionError || it.accounts.length >= MAX_ACCOUNTS_PER_ENTRY) return false;
        if (normalizedTitle && it.title.trim().toLowerCase() === normalizedTitle) return true;
        if (normalizedHost) {
          const itemHost = extractNormalizedHost(it.website);
          if (itemHost && itemHost === normalizedHost) return true;
        }
        return false;
      }) ?? null
    );
  }, [modalOpen, editingId, form.title, form.website, items]);

  function openAddModal() {
    setEditingId(null);
    setForm(createEmptyServiceForm());
    setRevealedFormAccountIds(new Set());
    setGeneratorAccountId(null);
    setConfirmRemoveAccountId(null);
    setError(null);
    setModalOpen(true);
  }

  function openEditModal(item: DecryptedPasswordItem) {
    setEditingId(item.id);
    setForm({
      title: item.title,
      website: item.website,
      notes: item.notes,
      category: item.category,
      accounts: item.accounts.map((acc) => ({ ...acc })),
    });
    setRevealedFormAccountIds(new Set());
    setGeneratorAccountId(null);
    setConfirmRemoveAccountId(null);
    setError(null);
    setModalOpen(true);
  }

  function openQuickAddModal(
    item: DecryptedPasswordItem,
    prefill?: Partial<QuickAddAccountFormState>
  ) {
    if (item.decryptionError) return;
    if (item.accounts.length >= MAX_ACCOUNTS_PER_ENTRY) {
      setError(`"${item.title}" already has the maximum of ${MAX_ACCOUNTS_PER_ENTRY} accounts.`);
      return;
    }
    setQuickAddTargetId(item.id);
    setQuickAddForm({
      label: prefill?.label ?? '',
      username: prefill?.username ?? '',
      password: prefill?.password ?? '',
      notes: prefill?.notes ?? '',
    });
    setQuickAddShowPw(false);
    setQuickAddShowGen(false);
    setError(null);
  }

  function switchNewModalToQuickAdd(target: DecryptedPasswordItem) {
    const draft = form.accounts[0];
    closeModal();
    openQuickAddModal(target, {
      label: draft?.label ?? '',
      username: draft?.username ?? '',
      password: draft?.password ?? '',
      notes: draft?.notes || form.notes,
    });
  }

  function updateFormAccount(
    accountId: string,
    patch: Partial<Omit<VaultAccountCredential, 'id'>>
  ) {
    setForm((prev) => ({
      ...prev,
      accounts: prev.accounts.map((acc) => (acc.id === accountId ? { ...acc, ...patch } : acc)),
    }));
  }

  function addAccountRowInForm() {
    if (form.accounts.length >= MAX_ACCOUNTS_PER_ENTRY) {
      setError(`A single service card can hold at most ${MAX_ACCOUNTS_PER_ENTRY} accounts.`);
      return;
    }
    setError(null);
    setForm((prev) => ({
      ...prev,
      accounts: [...prev.accounts, createEmptyAccount()],
    }));
  }

  function removeAccountRowInForm(accountId: string) {
    if (form.accounts.length <= 1) return;
    setForm((prev) => ({
      ...prev,
      accounts: prev.accounts.filter((acc) => acc.id !== accountId),
    }));
    setRevealedFormAccountIds((prev) => {
      if (!prev.has(accountId)) return prev;
      const next = new Set(prev);
      next.delete(accountId);
      return next;
    });
    if (generatorAccountId === accountId) {
      setGeneratorAccountId(null);
    }
    if (confirmRemoveAccountId === accountId) {
      setConfirmRemoveAccountId(null);
    }
  }

  function toggleRevealFormAccount(accountId: string) {
    setRevealedFormAccountIds((prev) => {
      const next = new Set(prev);
      if (next.has(accountId)) next.delete(accountId);
      else next.add(accountId);
      return next;
    });
  }

  async function handleSaveEntry(e: FormEvent) {
    e.preventDefault();
    if (savingRef.current || !vaultKey || !config) return;
    if (!form.title.trim()) {
      setError('Account / app name is required.');
      return;
    }
    if (form.accounts.length === 0) {
      setError('At least one account is required.');
      return;
    }
    for (let i = 0; i < form.accounts.length; i += 1) {
      const acc = form.accounts[i]!;
      if (!acc.username.trim() || !acc.password) {
        setError(
          form.accounts.length === 1
            ? 'Username/email and password are required.'
            : `Account ${i + 1} requires both a username/email and password.`
        );
        return;
      }
    }

    const epoch = lockEpochRef.current;
    const activeVaultId = config.vaultId;
    const activeVersion: 1 | 2 = config.version === 1 ? 1 : 2;
    const targetEditId = editingId;
    const primary = form.accounts[0]!;

    savingRef.current = true;
    setSavingEntry(true);
    setError(null);
    setNotice(null);
    try {
      const existingTarget = targetEditId ? items.find((it) => it.id === targetEditId) : undefined;
      const savePayload = {
        title: form.title,
        website: form.website,
        username: primary.username,
        password: primary.password,
        notes: form.notes,
        category: form.category,
        accounts: form.accounts,
      };
      const encrypted = await encryptPasswordEntry(
        vaultKey,
        {
          userId: user.uid,
          vaultId: activeVaultId,
          entryId: targetEditId ?? undefined,
          version: activeVersion,
        },
        savePayload
      );

      const persistOfflineSave = async () => {
        const nowIso = new Date().toISOString();
        await enqueueOfflinePasswordMutation({
          userId: user.uid,
          vaultId: activeVaultId,
          vaultVersion: activeVersion,
          entryId: encrypted.id,
          op: targetEditId ? 'update' : 'create',
          baseIv: targetEditId ? existingTarget?.serverIv : undefined,
          blob: {
            id: encrypted.id,
            vaultId: encrypted.vaultId,
            iv: encrypted.iv,
            ciphertext: encrypted.ciphertext,
            version: activeVersion,
          },
        });
        if (!mountedRef.current || epoch !== lockEpochRef.current) return;
        const normalizedAccounts = getEntryAccounts(savePayload);

        if (targetEditId) {
          setItems((prev) =>
            prev.map((it) =>
              it.id === targetEditId
                ? {
                    ...it,
                    ...savePayload,
                    accounts: normalizedAccounts,
                    updatedAt: nowIso,
                  }
                : it
            )
          );
          setActiveAccountByEntry((prev) => {
            const currentId = prev[targetEditId];
            if (currentId && normalizedAccounts.some((a) => a.id === currentId)) return prev;
            return { ...prev, [targetEditId]: normalizedAccounts[0]!.id };
          });
          setNotice('Updated encrypted login offline · Will auto-sync when online.');
        } else {
          setItems((prev) => [
            {
              id: encrypted.id,
              ...savePayload,
              accounts: normalizedAccounts,
              createdAt: nowIso,
              updatedAt: nowIso,
            },
            ...prev,
          ]);
          setTotalEntryCount((c) => c + 1);
          setNotice('Saved encrypted login offline · Will auto-sync when online.');
        }
        await refreshOutboxAndCacheState();
        closeModal();
      };

      const currentlyOnline = isOnline && (typeof navigator === 'undefined' || navigator.onLine);
      if (!currentlyOnline) {
        await persistOfflineSave();
        return;
      }

      try {
        if (targetEditId) {
          const { entry } = await updateEncryptedPasswordEntry(user, targetEditId, {
            vaultId: encrypted.vaultId,
            iv: encrypted.iv,
            ciphertext: encrypted.ciphertext,
            version: encrypted.version,
            expectedIv: existingTarget?.serverIv,
          });
          if (!mountedRef.current || epoch !== lockEpochRef.current) return;

          await applyOnlinePasswordMutationToCache({
            userId: user.uid,
            type: 'upsert_entry',
            entry,
          });

          const decrypted = await decryptPasswordEntry(
            vaultKey,
            { userId: user.uid, vaultId: activeVaultId },
            entry
          );
          if (!mountedRef.current || epoch !== lockEpochRef.current) return;

          const normalizedAccounts = getEntryAccounts(decrypted);
          setItems((prev) =>
            prev.map((it) =>
              it.id === targetEditId
                ? {
                    id: entry.id,
                    ...decrypted,
                    accounts: normalizedAccounts,
                    createdAt: entry.createdAt,
                    updatedAt: entry.updatedAt,
                    serverIv: entry.iv,
                  }
                : it
            )
          );
          setActiveAccountByEntry((prev) => {
            const currentId = prev[targetEditId];
            if (currentId && normalizedAccounts.some((a) => a.id === currentId)) return prev;
            return { ...prev, [targetEditId]: normalizedAccounts[0]!.id };
          });
          setRevealedIds((prev) => {
            const prefix = `${targetEditId}:`;
            let changed = false;
            const next = new Set<string>();
            for (const key of prev) {
              if (key.startsWith(prefix)) changed = true;
              else next.add(key);
            }
            return changed ? next : prev;
          });
          setNotice(
            normalizedAccounts.length > 1
              ? `Updated ${decrypted.title} (${normalizedAccounts.length} accounts) with a fresh AES-GCM nonce.`
              : 'Encrypted login updated with a fresh AES-GCM nonce.'
          );
        } else {
          const { entry } = await createEncryptedPasswordEntry(user, encrypted);
          if (!mountedRef.current || epoch !== lockEpochRef.current) return;

          await applyOnlinePasswordMutationToCache({
            userId: user.uid,
            type: 'upsert_entry',
            entry,
          });

          const decrypted = await decryptPasswordEntry(
            vaultKey,
            { userId: user.uid, vaultId: activeVaultId },
            entry
          );
          if (!mountedRef.current || epoch !== lockEpochRef.current) return;

          const normalizedAccounts = getEntryAccounts(decrypted);
          setItems((prev) => [
            {
              id: entry.id,
              ...decrypted,
              accounts: normalizedAccounts,
              createdAt: entry.createdAt,
              updatedAt: entry.updatedAt,
              serverIv: entry.iv,
            },
            ...prev,
          ]);
          setTotalEntryCount((c) => c + 1);
          setNotice(
            normalizedAccounts.length > 1
              ? `Saved ${decrypted.title} with ${normalizedAccounts.length} encrypted accounts.`
              : 'Encrypted login saved to your Password Vault.'
          );
        }

        closeModal();
      } catch (apiErr) {
        if (classifyAuthFailure(apiErr) === 'hard_auth_rejected') {
          await signOutAndWipeAll('Your session expired or was revoked.');
          return;
        }
        if (isLikelyNetworkError(apiErr)) {
          await persistOfflineSave();
          return;
        }
        throw apiErr;
      }
    } catch (err) {
      if (!mountedRef.current || epoch !== lockEpochRef.current) return;
      if (err instanceof ApiClientError && err.code === 'VAULT_EPOCH_MISMATCH') {
        lockVault('Your Password Vault was updated on another device. Please unlock again.');
        return;
      }
      if (err instanceof ApiClientError && err.code === 'ENTRY_VERSION_CONFLICT') {
        setError(
          'This service card was modified on another device. Lock and unlock to pull the latest version before editing.'
        );
        return;
      }
      setError(err instanceof Error ? err.message : 'Failed to save encrypted password');
    } finally {
      savingRef.current = false;
      if (mountedRef.current) setSavingEntry(false);
    }
  }

  async function handleQuickAddAccount(e: FormEvent) {
    e.preventDefault();
    if (savingRef.current || !vaultKey || !config || !quickAddTarget) return;

    if (!quickAddForm.username.trim() || !quickAddForm.password) {
      setError('Email or username and password are required.');
      return;
    }
    if (quickAddTarget.accounts.length >= MAX_ACCOUNTS_PER_ENTRY) {
      setError(`"${quickAddTarget.title}" already has the maximum of ${MAX_ACCOUNTS_PER_ENTRY} accounts.`);
      return;
    }

    const epoch = lockEpochRef.current;
    const activeVaultId = config.vaultId;
    const activeVersion: 1 | 2 = config.version === 1 ? 1 : 2;
    const targetId = quickAddTarget.id;
    const newAccount: VaultAccountCredential = {
      id: createVaultAccountId(),
      label: quickAddForm.label.trim().slice(0, MAX_ACCOUNT_LABEL_LENGTH),
      username: quickAddForm.username.trim().slice(0, 200),
      password: quickAddForm.password.slice(0, 512),
      notes: quickAddForm.notes.trim().slice(0, MAX_ACCOUNT_NOTES_LENGTH),
    };
    const nextAccounts = [...quickAddTarget.accounts, newAccount];

    savingRef.current = true;
    setSavingEntry(true);
    setError(null);
    setNotice(null);
    try {
      const quickPayload = {
        title: quickAddTarget.title,
        website: quickAddTarget.website,
        username: nextAccounts[0]!.username,
        password: nextAccounts[0]!.password,
        notes: quickAddTarget.notes,
        category: quickAddTarget.category,
        accounts: nextAccounts,
      };
      const encrypted = await encryptPasswordEntry(
        vaultKey,
        {
          userId: user.uid,
          vaultId: activeVaultId,
          entryId: targetId,
          version: activeVersion,
        },
        quickPayload
      );

      const persistOfflineQuickAdd = async () => {
        const nowIso = new Date().toISOString();
        await enqueueOfflinePasswordMutation({
          userId: user.uid,
          vaultId: activeVaultId,
          vaultVersion: activeVersion,
          entryId: targetId,
          op: 'update',
          baseIv: quickAddTarget.serverIv,
          blob: {
            id: encrypted.id,
            vaultId: encrypted.vaultId,
            iv: encrypted.iv,
            ciphertext: encrypted.ciphertext,
            version: activeVersion,
          },
        });
        if (!mountedRef.current || epoch !== lockEpochRef.current) return;
        setItems((prev) =>
          prev.map((it) =>
            it.id === targetId
              ? {
                  ...it,
                  ...quickPayload,
                  accounts: nextAccounts,
                  updatedAt: nowIso,
                }
              : it
          )
        );
        setActiveAccountByEntry((prev) => ({ ...prev, [targetId]: newAccount.id }));
        await refreshOutboxAndCacheState();
        closeQuickAddModal();
        setNotice(
          `Added account to ${quickAddTarget.title} offline (${nextAccounts.length} accounts total) · Will auto-sync when online.`
        );
      };

      const currentlyOnline = isOnline && (typeof navigator === 'undefined' || navigator.onLine);
      if (!currentlyOnline) {
        await persistOfflineQuickAdd();
        return;
      }

      try {
        const { entry } = await updateEncryptedPasswordEntry(user, targetId, {
          vaultId: encrypted.vaultId,
          iv: encrypted.iv,
          ciphertext: encrypted.ciphertext,
          version: encrypted.version,
          expectedIv: quickAddTarget.serverIv,
        });
        if (!mountedRef.current || epoch !== lockEpochRef.current) return;

        await applyOnlinePasswordMutationToCache({
          userId: user.uid,
          type: 'upsert_entry',
          entry,
        });

        const decrypted = await decryptPasswordEntry(
          vaultKey,
          { userId: user.uid, vaultId: activeVaultId },
          entry
        );
        if (!mountedRef.current || epoch !== lockEpochRef.current) return;

        const normalizedAccounts = getEntryAccounts(decrypted);
        const addedAccount =
          normalizedAccounts.find((a) => a.id === newAccount.id) ??
          normalizedAccounts[normalizedAccounts.length - 1]!;

        setItems((prev) =>
          prev.map((it) =>
            it.id === targetId
              ? {
                  id: entry.id,
                  ...decrypted,
                  accounts: normalizedAccounts,
                  createdAt: entry.createdAt,
                  updatedAt: entry.updatedAt,
                  serverIv: entry.iv,
                }
              : it
          )
        );
        setActiveAccountByEntry((prev) => ({ ...prev, [targetId]: addedAccount.id }));
        setRevealedIds((prev) => {
          const prefix = `${targetId}:`;
          let changed = false;
          const next = new Set<string>();
          for (const key of prev) {
            if (key.startsWith(prefix)) changed = true;
            else next.add(key);
          }
          return changed ? next : prev;
        });
        closeQuickAddModal();
        setNotice(
          `Added account to ${decrypted.title} (${normalizedAccounts.length} accounts total in this card).`
        );
      } catch (apiErr) {
        if (classifyAuthFailure(apiErr) === 'hard_auth_rejected') {
          await signOutAndWipeAll('Your session expired or was revoked.');
          return;
        }
        if (isLikelyNetworkError(apiErr)) {
          await persistOfflineQuickAdd();
          return;
        }
        throw apiErr;
      }
    } catch (err) {
      if (!mountedRef.current || epoch !== lockEpochRef.current) return;
      if (err instanceof ApiClientError && err.code === 'VAULT_EPOCH_MISMATCH') {
        lockVault('Your Password Vault was updated on another device. Please unlock again.');
        return;
      }
      if (err instanceof ApiClientError && err.code === 'ENTRY_VERSION_CONFLICT') {
        setError(
          'This service card was modified on another device. Lock and unlock to refresh before adding an account.'
        );
        return;
      }
      setError(err instanceof Error ? err.message : 'Failed to add account to card');
    } finally {
      savingRef.current = false;
      if (mountedRef.current) setSavingEntry(false);
    }
  }

  async function handleDeleteEntry(id: string) {
    if (!config) return;
    const epoch = lockEpochRef.current;
    const activeVersion: 1 | 2 = config.version === 1 ? 1 : 2;
    setMutatingId(id);
    setError(null);
    setNotice(null);

    const applyLocalDeleteUi = (message: string) => {
      setItems((prev) => prev.filter((it) => it.id !== id));
      setActiveAccountByEntry((prev) => {
        if (!(id in prev)) return prev;
        const next = { ...prev };
        delete next[id];
        return next;
      });
      setRevealedIds((prev) => {
        const prefix = `${id}:`;
        let changed = false;
        const next = new Set<string>();
        for (const key of prev) {
          if (key.startsWith(prefix)) changed = true;
          else next.add(key);
        }
        return changed ? next : prev;
      });
      setTotalEntryCount((c) => Math.max(0, c - 1));
      setConfirmDeleteId(null);
      setNotice(message);
    };

    const persistOfflineDelete = async () => {
      await enqueueOfflinePasswordMutation({
        userId: user.uid,
        vaultId: config.vaultId,
        vaultVersion: activeVersion,
        entryId: id,
        op: 'delete',
      });
      if (!mountedRef.current || epoch !== lockEpochRef.current) return;
      await refreshOutboxAndCacheState();
      applyLocalDeleteUi('Deletion queued offline · Will sync when online.');
    };

    try {
      const currentlyOnline = isOnline && (typeof navigator === 'undefined' || navigator.onLine);
      if (!currentlyOnline) {
        await persistOfflineDelete();
        return;
      }

      try {
        await deleteEncryptedPasswordEntry(user, id, {
          vaultId: config.vaultId,
          version: activeVersion,
        });
        if (!mountedRef.current || epoch !== lockEpochRef.current) return;
        await applyOnlinePasswordMutationToCache({
          userId: user.uid,
          type: 'delete_entry',
          entryId: id,
        });
        await discardPasswordOutboxItem(user.uid, id);
        await refreshOutboxAndCacheState();
        applyLocalDeleteUi('Service card permanently deleted.');
      } catch (apiErr) {
        if (classifyAuthFailure(apiErr) === 'hard_auth_rejected') {
          await signOutAndWipeAll('Your session expired or was revoked.');
          return;
        }
        if (isLikelyNetworkError(apiErr)) {
          await persistOfflineDelete();
          return;
        }
        throw apiErr;
      }
    } catch (err) {
      if (!mountedRef.current || epoch !== lockEpochRef.current) return;
      if (err instanceof ApiClientError && err.code === 'VAULT_EPOCH_MISMATCH') {
        lockVault('Your Password Vault was updated on another device. Please unlock again.');
        return;
      }
      setError(err instanceof Error ? err.message : 'Failed to delete entry');
    } finally {
      if (mountedRef.current) setMutatingId(null);
    }
  }

  async function handleResolveConflictKeepLocal(op: OfflinePasswordOutboxRecord) {
    if (!vaultKey || !config || !op.conflictServerEntry || !isOnline) return;
    const localItem = items.find((it) => it.id === op.entryId);
    if (!localItem || localItem.decryptionError) return;

    const epoch = lockEpochRef.current;
    const activeVersion: 1 | 2 = config.version === 1 ? 1 : 2;
    setResolvingConflictId(op.entryId);
    setError(null);
    try {
      const encrypted = await encryptPasswordEntry(
        vaultKey,
        {
          userId: user.uid,
          vaultId: config.vaultId,
          entryId: op.entryId,
          version: activeVersion,
        },
        {
          title: localItem.title,
          website: localItem.website,
          username: localItem.accounts[0]?.username ?? localItem.username,
          password: localItem.accounts[0]?.password ?? localItem.password,
          notes: localItem.notes,
          category: localItem.category,
          accounts: localItem.accounts,
        }
      );

      const { entry } = await updateEncryptedPasswordEntry(user, op.entryId, {
        vaultId: encrypted.vaultId,
        iv: encrypted.iv,
        ciphertext: encrypted.ciphertext,
        version: encrypted.version,
        expectedIv: op.conflictServerEntry.iv,
      });
      if (!mountedRef.current || epoch !== lockEpochRef.current) return;

      await applyOnlinePasswordMutationToCache({
        userId: user.uid,
        type: 'upsert_entry',
        entry,
      });
      await discardPasswordOutboxItem(user.uid, op.entryId);
      await refreshOutboxAndCacheState();
      setNotice(`Synced your local edits for "${localItem.title}".`);
    } catch (err) {
      if (!mountedRef.current || epoch !== lockEpochRef.current) return;
      setError(err instanceof Error ? err.message : 'Could not resolve conflict');
    } finally {
      if (mountedRef.current) setResolvingConflictId(null);
    }
  }

  async function handleDiscardOutboxOp(op: OfflinePasswordOutboxRecord) {
    setResolvingConflictId(op.entryId);
    setError(null);
    try {
      if (op.conflictServerEntry) {
        await applyOnlinePasswordMutationToCache({
          userId: user.uid,
          type: 'upsert_entry',
          entry: op.conflictServerEntry,
        });
      }
      await discardPasswordOutboxItem(user.uid, op.entryId);
      const [cache, outbox] = await Promise.all([
        readOfflinePasswordVaultCache(user.uid),
        listPasswordOutbox(user.uid),
      ]);
      const merged = mergeEncryptedVaultWithOutbox(cache, outbox);
      if (vaultKey && config && merged.configured && merged.config?.vaultId === config.vaultId) {
        const serverIvById = new Map<string, string>();
        for (const e of cache?.entries ?? []) serverIvById.set(e.id, e.iv);
        const decrypted = await decryptAll(vaultKey, config.vaultId, merged.entries, serverIvById);
        if (mountedRef.current) {
          setItems(decrypted);
          setTotalEntryCount(merged.totalCount);
        }
      }
      await refreshOutboxAndCacheState();
      setNotice('Kept server version and cleared offline conflict.');
    } finally {
      if (mountedRef.current) setResolvingConflictId(null);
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

  function selectCardAccount(entryId: string, accountId: string) {
    setActiveAccountByEntry((prev) => ({ ...prev, [entryId]: accountId }));
    // Auto-hide any previously revealed password on this card when switching accounts
    setRevealedIds((prev) => {
      const prefix = `${entryId}:`;
      let changed = false;
      const next = new Set<string>();
      for (const key of prev) {
        if (key.startsWith(prefix)) changed = true;
        else next.add(key);
      }
      return changed ? next : prev;
    });
  }

  function toggleReveal(entryId: string, accountId: string) {
    const compositeKey = `${entryId}:${accountId}`;
    setRevealedIds((prev) => {
      const next = new Set(prev);
      if (next.has(compositeKey)) next.delete(compositeKey);
      else next.add(compositeKey);
      return next;
    });
  }

  function generatePasswordForAccount(accountId: string) {
    const generated = generateStrongPassword({
      length: genLength,
      uppercase: genUpper,
      lowercase: genLower,
      numbers: genNumbers,
      symbols: genSymbols,
    });
    updateFormAccount(accountId, { password: generated });
    setRevealedFormAccountIds((prev) => {
      const next = new Set(prev);
      next.add(accountId);
      return next;
    });
  }

  function generatePasswordForQuickAdd() {
    const generated = generateStrongPassword({
      length: genLength,
      uppercase: genUpper,
      lowercase: genLower,
      numbers: genNumbers,
      symbols: genSymbols,
    });
    setQuickAddForm((prev) => ({ ...prev, password: generated }));
    setQuickAddShowPw(true);
  }

  const filteredItems = useMemo(() => {
    const q = search.trim().toLowerCase();
    return items.filter((item) => {
      if (categoryFilter !== 'all' && item.category !== categoryFilter) return false;
      if (!q) return true;
      return (
        item.title.toLowerCase().includes(q) ||
        item.website.toLowerCase().includes(q) ||
        item.notes.toLowerCase().includes(q) ||
        item.accounts.some((acc) => accountMatchesQuery(acc, q))
      );
    });
  }, [items, search, categoryFilter]);

  const totalAccountCount = useMemo(
    () => items.reduce((sum, it) => sum + (it.decryptionError ? 0 : it.accounts.length), 0),
    [items]
  );

  const masterStrength = evaluatePasswordStrength(passphrase);
  const recoverStrength = evaluatePasswordStrength(recoverNewPassphrase);
  const quickAddStrength = evaluatePasswordStrength(quickAddForm.password);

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
    <div className="mx-auto w-full min-w-0 max-w-5xl space-y-5 sm:space-y-6">
      {/* Header */}
      <div className="flex min-w-0 flex-wrap items-center justify-between gap-3 sm:gap-4">
        <div className="min-w-0 space-y-1.5">
          <div className="flex flex-wrap items-center gap-2">
            <h2 className="text-lg font-semibold tracking-tight text-white sm:text-xl">
              Password Vault
            </h2>
            <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-0.5 font-mono text-[10px] font-medium text-emerald-300 sm:text-[11px]">
              <ShieldCheck className="h-3.5 w-3.5 shrink-0" />
              Zero-Knowledge AES-256-GCM
            </span>
            {!isOnline ? (
              <span className="inline-flex items-center gap-1 rounded-full border border-amber-500/35 bg-amber-500/15 px-2.5 py-0.5 text-[10px] font-medium text-amber-200 sm:text-[11px]">
                <CloudOff className="h-3 w-3 shrink-0" />
                Offline Mode
              </span>
            ) : hasOfflineCache ? (
              <span className="inline-flex items-center gap-1 rounded-full border border-sky-500/30 bg-sky-500/10 px-2.5 py-0.5 text-[10px] font-medium text-sky-200 sm:text-[11px]">
                Offline Ready
              </span>
            ) : null}
          </div>
          <p className="text-xs leading-relaxed text-slate-400">
            Save your Facebook, Google, banking, and work passwords securely—encrypted in your
            browser with non-destructive Master Passphrase recovery.
          </p>
        </div>

        {vaultKey ? (
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={openAddModal}
              className="inline-flex items-center gap-1.5 rounded-xl bg-indigo-600 px-3 py-2 text-xs font-semibold text-white transition hover:bg-indigo-500 sm:px-3.5"
            >
              <Plus className="h-4 w-4 shrink-0" />
              Add Password
            </button>
            {config?.version === 2 ? (
              <button
                type="button"
                disabled={settingsBusy || !isOnline}
                title={!isOnline ? 'Requires internet connection' : undefined}
                onClick={() => void openRecoverySettingsModal('update_recovery')}
                className="inline-flex items-center gap-1.5 rounded-xl border border-slate-700 bg-slate-900 px-3 py-2 text-xs font-medium text-slate-200 transition hover:bg-slate-800 disabled:opacity-45"
              >
                <Smartphone className="h-3.5 w-3.5 shrink-0 text-emerald-300" />
                {config.totpEnabled ? 'Recovery & 2FA' : 'Link Authenticator'}
              </button>
            ) : null}
            <button
              type="button"
              onClick={() => lockVault('Password Vault locked.')}
              className="inline-flex items-center gap-1.5 rounded-xl border border-slate-700 bg-slate-900 px-3 py-2 text-xs font-medium text-slate-200 transition hover:bg-slate-800"
            >
              <Lock className="h-3.5 w-3.5 shrink-0 text-amber-300" />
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
        <div className="mx-auto w-full min-w-0 max-w-xl rounded-3xl border border-slate-800 bg-slate-950/90 p-5 shadow-2xl sm:p-7">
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
                  disabled={initEnrollmentBusy || !isOnline}
                  className="inline-flex w-full items-center justify-center gap-2 rounded-xl bg-indigo-600 px-4 py-3 text-sm font-semibold text-white transition hover:bg-indigo-500 disabled:opacity-50"
                >
                  {!isOnline
                    ? 'Internet connection required for first-time setup'
                    : initEnrollmentBusy
                      ? 'Preparing Recovery Setup…'
                      : 'Continue to Recovery Setup'}
                  {isOnline ? <ArrowRight className="h-4 w-4" /> : null}
                </button>
              </form>
            </>
          ) : (
            <>
              <h3 className="mt-5 text-lg font-semibold text-white">
                Set up Password Recovery Options (Never Lose Your Passwords)
              </h3>
              <p className="mt-1.5 text-xs leading-relaxed text-slate-400">
                Enable one or both recovery options below. If you forget your Master Passphrase
                later, you can choose <strong className="text-emerald-300">either</strong> option to
                reset it while keeping all saved passwords safe.
              </p>

              <form
                autoComplete="off"
                onSubmit={(e) => void handleCompleteSetupV2(e)}
                className="mt-5 space-y-5"
              >
                {/* Option 1: Personal Recovery Question & Answer */}
                <div className="space-y-3 rounded-2xl border border-slate-800 bg-slate-900/40 p-4">
                  <div className="flex items-start justify-between gap-3">
                    <div>
                      <span className="text-xs font-semibold text-white">
                        Option 1: Personal Recovery Question
                      </span>
                      <p className="mt-0.5 text-[11px] text-slate-400">
                        Reset your Master Passphrase simply by answering your personal question.
                      </p>
                    </div>
                    <label className="inline-flex cursor-pointer items-center gap-2 text-xs font-medium text-indigo-200">
                      <input
                        type="checkbox"
                        checked={enableQuestion}
                        onChange={(e) => setEnableQuestion(e.target.checked)}
                        className="h-4 w-4 accent-indigo-500"
                      />
                      Enable
                    </label>
                  </div>

                  {enableQuestion ? (
                    <div className="space-y-3 border-t border-slate-800 pt-3">
                      <div>
                        <label
                          htmlFor="rec-question"
                          className="mb-1.5 block text-xs font-medium text-slate-200"
                        >
                          Personal Recovery Question *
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
                          required={enableQuestion}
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
                            required={enableQuestion}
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
                  ) : null}
                </div>

                {/* Option 2: Microsoft Authenticator */}
                <div className="space-y-3 rounded-2xl border border-emerald-500/25 bg-emerald-500/[0.04] p-4">
                  <div className="flex items-start justify-between gap-3">
                    <div>
                      <div className="flex items-center gap-2">
                        <Smartphone className="h-4 w-4 text-emerald-300" />
                        <span className="text-xs font-semibold text-white">
                          Option 2: Microsoft Authenticator
                        </span>
                      </div>
                      <p className="mt-1 text-[11px] leading-relaxed text-slate-400">
                        Reset your Master Passphrase using a 6-digit code from Microsoft
                        Authenticator—as an independent alternative to your recovery question.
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
                        <div className="w-full min-w-0 flex-1 space-y-2 text-[11px] text-slate-300">
                          <p className="font-medium text-white">How to link Microsoft Authenticator:</p>
                          <ol className="list-decimal space-y-1 pl-4 text-slate-400">
                            <li>Open <strong className="text-slate-200">Microsoft Authenticator</strong> on your phone.</li>
                            <li>Tap <strong className="text-slate-200">+</strong> → <strong className="text-slate-200">Other account (Google, Facebook, etc.)</strong>.</li>
                            <li>Scan this QR code (or enter the manual key below).</li>
                          </ol>
                          <div className="flex min-w-0 items-center gap-1.5 pt-1">
                            <code className="min-w-0 flex-1 truncate rounded-lg border border-slate-800 bg-black/50 px-2 py-1 font-mono text-[10px] text-emerald-300">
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
        <div className="mx-auto w-full min-w-0 max-w-xl rounded-3xl border border-slate-800 bg-slate-950/90 p-5 shadow-2xl sm:p-7">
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
                    disabled={authBusy || resetBusy || !isOnline}
                    title={!isOnline ? 'Recovery requires an internet connection' : undefined}
                    onClick={() => void openNonDestructiveRecovery()}
                    className="text-xs font-medium text-indigo-300 transition hover:text-indigo-200 disabled:opacity-45"
                  >
                    {isOnline
                      ? 'Forgot Master Passphrase? Reset without losing passwords'
                      : 'Master Passphrase recovery requires an internet connection'}
                  </button>
                ) : (
                  <button
                    type="button"
                    disabled={authBusy || resetBusy || !isOnline}
                    title={!isOnline ? 'Vault wipe requires an internet connection' : undefined}
                    onClick={() => {
                      setError(null);
                      clearRecoveryForms();
                      lockedModeRef.current = 'wipe';
                      setLockedMode('wipe');
                    }}
                    className="text-xs text-slate-400 transition hover:text-rose-300 disabled:opacity-45"
                  >
                    {isOnline
                      ? 'Forgot Master Passphrase? (Legacy vault wipe)'
                      : 'Vault wipe requires an internet connection'}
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
                Choose a verification method below to set a new Master Passphrase. Your saved
                passwords will <strong className="text-emerald-300">NOT be wiped</strong>.
              </p>

              {loadingRecoveryMeta || !recoveryMeta ? (
                <div className="mt-6 h-32 animate-pulse rounded-2xl bg-slate-900/70" />
              ) : (
                <form
                  autoComplete="off"
                  onSubmit={(e) => void handleNonDestructiveRecover(e)}
                  className="mt-5 space-y-4"
                >
                  {/* Independent Either/Or Verification Method Selector */}
                  {recoveryMeta.questionRecoveryAvailable && recoveryMeta.totpRecoveryAvailable ? (
                    <div className="space-y-1.5">
                      <span className="block text-[11px] font-medium text-slate-300">
                        Choose how you want to verify (only one needed):
                      </span>
                      <div
                        role="tablist"
                        aria-label="Choose verification method"
                        className="grid grid-cols-1 gap-1.5 rounded-2xl border border-slate-800 bg-slate-900/70 p-1.5 min-[380px]:grid-cols-2 min-[380px]:gap-2"
                      >
                        <button
                          type="button"
                          role="tab"
                          aria-selected={recoverMethod === 'question'}
                          onClick={() => {
                            setError(null);
                            setRecoverMethod('question');
                          }}
                          className={`flex items-center justify-center gap-1.5 rounded-xl px-3 py-2 text-xs font-semibold transition ${
                            recoverMethod === 'question'
                              ? 'bg-indigo-600 text-white shadow-sm'
                              : 'text-slate-400 hover:bg-slate-800 hover:text-slate-200'
                          }`}
                        >
                          <KeyRound className="h-3.5 w-3.5" />
                          Recovery Question
                        </button>
                        <button
                          type="button"
                          role="tab"
                          aria-selected={recoverMethod === 'totp'}
                          onClick={() => {
                            setError(null);
                            setRecoverMethod('totp');
                          }}
                          className={`flex items-center justify-center gap-1.5 rounded-xl px-3 py-2 text-xs font-semibold transition ${
                            recoverMethod === 'totp'
                              ? 'bg-emerald-600 text-white shadow-sm'
                              : 'text-slate-400 hover:bg-slate-800 hover:text-slate-200'
                          }`}
                        >
                          <Smartphone className="h-3.5 w-3.5" />
                          Microsoft Authenticator
                        </button>
                      </div>
                    </div>
                  ) : null}

                  {recoveryMeta.totpNeedsSync ? (
                    <div className="rounded-xl border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-[11px] text-amber-200">
                      Reset with your <strong>Recovery Question</strong> below now (no authenticator
                      code required). After unlocking, save <strong>Recovery Options</strong> once to
                      also enable standalone Microsoft Authenticator resets.
                    </div>
                  ) : null}

                  {recoverMethod === 'question' && recoveryMeta.questionRecoveryAvailable ? (
                    <>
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
                    </>
                  ) : (
                    <div className="rounded-xl border border-emerald-500/25 bg-emerald-500/[0.05] p-4 space-y-2.5">
                      <label
                        htmlFor="recover-totp"
                        className="flex items-center gap-1.5 text-xs font-medium text-emerald-200"
                      >
                        <Smartphone className="h-4 w-4 text-emerald-300" />
                        Microsoft Authenticator 6-Digit Code *
                      </label>
                      <p className="text-[11px] text-slate-400">
                        Open Microsoft Authenticator on your phone and enter the current 6-digit
                        code for MediaVault—no recovery question answer needed.
                      </p>
                      <input
                        id="recover-totp"
                        type="text"
                        inputMode="numeric"
                        required
                        autoFocus
                        maxLength={12}
                        autoComplete="one-time-code"
                        value={recoverTotpCode}
                        onChange={(e) => setRecoverTotpCode(e.target.value)}
                        placeholder="000000"
                        className="w-44 rounded-xl border border-emerald-500/35 bg-slate-950 px-3.5 py-2.5 text-center font-mono text-sm tracking-[0.25em] text-white outline-none focus:border-emerald-400"
                      />
                    </div>
                  )}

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
        <div className="min-w-0 space-y-4 sm:space-y-5">
          {/* Legacy v1 Vault Upgrade Banner */}
          {config && config.version === 1 ? (
            <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-amber-500/35 bg-amber-500/10 px-4 py-3 text-xs text-amber-100">
              <div className="space-y-0.5">
                <p className="font-semibold text-white">
                  Enable Non-Destructive Master Passphrase Reset
                </p>
                <p className="text-amber-200/85">
                  Upgrade your vault in one step to add a Recovery Question and/or Microsoft
                  Authenticator so you can reset your Master Passphrase using either option without
                  losing saved passwords.
                </p>
              </div>
              <button
                type="button"
                disabled={!isOnline}
                title={!isOnline ? 'Requires internet connection' : undefined}
                onClick={() => void openRecoverySettingsModal('upgrade')}
                className="shrink-0 rounded-xl bg-amber-500 px-3.5 py-2 text-xs font-semibold text-slate-950 transition hover:bg-amber-400 disabled:opacity-45"
              >
                Enable Recovery
              </button>
            </div>
          ) : config && config.version === 2 && config.totpNeedsSync ? (
            <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-emerald-500/35 bg-emerald-500/10 px-4 py-3 text-xs text-emerald-100">
              <div className="space-y-0.5">
                <p className="font-semibold text-white">
                  Activate Standalone Microsoft Authenticator Reset
                </p>
                <p className="text-emerald-200/85">
                  Save your Recovery Options once so you can choose either your Recovery Question or
                  Microsoft Authenticator independently when resetting your Master Passphrase.
                </p>
              </div>
              <button
                type="button"
                disabled={settingsBusy || !isOnline}
                title={!isOnline ? 'Requires internet connection' : undefined}
                onClick={() => void openRecoverySettingsModal('update_recovery')}
                className="shrink-0 rounded-xl bg-emerald-500 px-3.5 py-2 text-xs font-semibold text-slate-950 transition hover:bg-emerald-400 disabled:opacity-45"
              >
                Activate Now
              </button>
            </div>
          ) : null}

          {/* Offline Conflict & Failed Sync Resolution Card */}
          {conflictOps.length > 0 || failedOps.length > 0 ? (
            <div className="space-y-3 rounded-2xl border border-rose-500/40 bg-rose-500/10 p-4 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2 font-semibold text-rose-100">
                  <AlertTriangle className="h-4 w-4 text-rose-400" />
                  <span>
                    {conflictOps.length + failedOps.length} offline password{' '}
                    {conflictOps.length + failedOps.length === 1 ? 'change needs' : 'changes need'}{' '}
                    your review
                  </span>
                </div>
                {isOnline && onTriggerSync ? (
                  <button
                    type="button"
                    onClick={onTriggerSync}
                    className="inline-flex items-center gap-1 rounded-lg border border-white/15 bg-white/10 px-2.5 py-1 text-[11px] font-medium text-white hover:bg-white/20"
                  >
                    <RefreshCw className="h-3 w-3" />
                    Retry Sync
                  </button>
                ) : null}
              </div>
              <div className="space-y-2">
                {[...conflictOps, ...failedOps].map((op) => {
                  const localMatch = items.find((it) => it.id === op.entryId);
                  const isBusyResolve = resolvingConflictId === op.entryId;
                  return (
                    <div
                      key={op.key}
                      className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-rose-500/25 bg-black/35 px-3 py-2.5"
                    >
                      <div className="min-w-0">
                        <p className="font-medium text-white">
                          {localMatch?.title ?? `Entry ${op.entryId.slice(0, 8)}`} ({op.op})
                        </p>
                        <p className="text-[11px] text-rose-200/85">
                          {op.lastError ?? 'Could not sync offline change.'}
                        </p>
                      </div>
                      <div className="flex flex-wrap items-center gap-1.5">
                        {op.syncStatus === 'conflict' && op.conflictServerEntry && isOnline ? (
                          <button
                            type="button"
                            disabled={isBusyResolve}
                            onClick={() => void handleResolveConflictKeepLocal(op)}
                            className="rounded-lg bg-indigo-600 px-2.5 py-1 text-[11px] font-semibold text-white hover:bg-indigo-500 disabled:opacity-50"
                          >
                            Keep My Offline Edit
                          </button>
                        ) : null}
                        <button
                          type="button"
                          disabled={isBusyResolve}
                          onClick={() => void handleDiscardOutboxOp(op)}
                          className="rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1 text-[11px] font-medium text-slate-200 hover:bg-slate-800 disabled:opacity-50"
                        >
                          {op.conflictServerEntry ? 'Keep Server Version' : 'Discard Change'}
                        </button>
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          ) : null}

          {/* Search & Category Filter */}
          <div className="flex min-w-0 flex-col gap-2.5 sm:flex-row sm:flex-wrap sm:items-center sm:justify-between sm:gap-3">
            <div className="relative w-full min-w-0 sm:min-w-[220px] sm:flex-1">
              <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500" />
              <input
                type="search"
                autoComplete="off"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search service, username, label, website…"
                className="w-full rounded-xl border border-slate-800 bg-slate-900 py-2 pl-9 pr-3 text-xs text-white placeholder-slate-500 outline-none focus:border-indigo-500"
              />
            </div>

            <div className="flex flex-wrap items-center gap-1.5">
              {items.length > 0 ? (
                <span className="mr-0.5 rounded-full border border-slate-800 bg-slate-950 px-2.5 py-1 font-mono text-[11px] text-slate-400">
                  {items.length} {items.length === 1 ? 'service' : 'services'} ·{' '}
                  {totalAccountCount} {totalAccountCount === 1 ? 'account' : 'accounts'}
                </span>
              ) : null}
              {CATEGORIES.map((cat) => (
                <button
                  key={cat.id}
                  type="button"
                  onClick={() => setCategoryFilter(cat.id)}
                  className={`rounded-lg px-2.5 py-1.5 text-xs font-medium transition sm:px-3 ${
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
            <div className="grid w-full min-w-0 grid-cols-1 gap-3.5 sm:gap-4 md:grid-cols-2">
              {filteredItems.map((item) => {
                const activeAccount = resolveActiveAccount(item, activeAccountByEntry, search);
                const revealKey = `${item.id}:${activeAccount.id}`;
                const isRevealed = revealedIds.has(revealKey);
                const safeHref = sanitizeExternalHttpUrl(item.website);
                const isDeleting = confirmDeleteId === item.id;
                const isBusy = mutatingId === item.id;
                const accountCount = item.accounts.length;
                const atAccountLimit = accountCount >= MAX_ACCOUNTS_PER_ENTRY;
                const userCopyKey = `user:${item.id}:${activeAccount.id}`;
                const pwCopyKey = `pw:${item.id}:${activeAccount.id}`;

                return (
                  <div
                    key={item.id}
                    className="flex w-full min-w-0 max-w-full flex-col justify-between overflow-hidden rounded-2xl border border-slate-800 bg-slate-950/85 p-4 transition hover:border-slate-700 sm:p-5"
                  >
                    <div className="min-w-0">
                      <div className="flex min-w-0 items-start justify-between gap-2 sm:gap-3">
                        <div className="flex min-w-0 flex-1 items-center gap-2.5 sm:gap-3">
                          <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl border border-indigo-500/25 bg-indigo-500/15 text-sm font-bold uppercase text-indigo-200 sm:h-10 sm:w-10">
                            {(item.title.trim()[0] ?? '?').toUpperCase()}
                          </div>
                          <div className="min-w-0 flex-1">
                            <div className="flex flex-wrap items-center gap-1.5">
                              <h3 className="max-w-full truncate text-sm font-semibold text-white">
                                {item.title}
                              </h3>
                              <span
                                className={`shrink-0 rounded-full border px-2 py-0.5 text-[10px] font-medium capitalize ${categoryStyle(item.category)}`}
                              >
                                {item.category}
                              </span>
                              {!item.decryptionError && accountCount > 1 ? (
                                <span className="shrink-0 rounded-full border border-indigo-500/30 bg-indigo-500/15 px-2 py-0.5 font-mono text-[10px] font-medium text-indigo-200">
                                  {accountCount} accounts
                                </span>
                              ) : null}
                              {outboxMap.has(item.id) ? (
                                <span
                                  className={`shrink-0 rounded-full border px-2 py-0.5 text-[10px] font-medium ${
                                    outboxMap.get(item.id)?.syncStatus === 'conflict' ||
                                    outboxMap.get(item.id)?.syncStatus === 'failed'
                                      ? 'border-rose-500/40 bg-rose-500/15 text-rose-200'
                                      : 'border-amber-500/35 bg-amber-500/15 text-amber-200'
                                  }`}
                                >
                                  {outboxMap.get(item.id)?.syncStatus === 'conflict'
                                    ? 'Conflict'
                                    : outboxMap.get(item.id)?.syncStatus === 'failed'
                                      ? 'Sync failed'
                                      : 'Pending sync'}
                                </span>
                              ) : null}
                            </div>
                            {safeHref ? (
                              <a
                                href={safeHref}
                                target="_blank"
                                rel="noopener noreferrer"
                                className="mt-0.5 flex min-w-0 max-w-full items-center gap-1 text-[11px] text-indigo-400 hover:text-indigo-300"
                              >
                                <span className="min-w-0 truncate">{item.website}</span>
                                <ExternalLink className="h-3 w-3 shrink-0" />
                              </a>
                            ) : item.website ? (
                              <p className="mt-0.5 truncate text-[11px] text-slate-500">
                                {item.website}
                              </p>
                            ) : null}
                          </div>
                        </div>

                        <div className="flex shrink-0 items-center gap-0.5 sm:gap-1">
                          {!item.decryptionError ? (
                            <>
                              <button
                                type="button"
                                disabled={atAccountLimit}
                                onClick={() => openQuickAddModal(item)}
                                title={
                                  atAccountLimit
                                    ? `Maximum of ${MAX_ACCOUNTS_PER_ENTRY} accounts reached`
                                    : `Add another account to ${item.title}`
                                }
                                aria-label={`Add another account to ${item.title}`}
                                className="rounded-lg p-1.5 text-slate-400 transition hover:bg-indigo-500/15 hover:text-indigo-300 disabled:cursor-not-allowed disabled:opacity-35"
                              >
                                <UserPlus className="h-3.5 w-3.5" />
                              </button>
                              <button
                                type="button"
                                onClick={() => openEditModal(item)}
                                title={`Edit ${item.title}`}
                                aria-label={`Edit ${item.title}`}
                                className="rounded-lg p-1.5 text-slate-400 transition hover:bg-slate-800 hover:text-white"
                              >
                                <Edit3 className="h-3.5 w-3.5" />
                              </button>
                            </>
                          ) : null}
                          <button
                            type="button"
                            onClick={() => setConfirmDeleteId(isDeleting ? null : item.id)}
                            title={`Delete ${item.title}`}
                            aria-label={`Delete ${item.title}`}
                            className="rounded-lg p-1.5 text-slate-400 transition hover:bg-rose-500/15 hover:text-rose-300"
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </button>
                        </div>
                      </div>

                      {!item.decryptionError ? (
                        <div className="mt-3.5 min-w-0 space-y-2.5 sm:mt-4">
                          {/* Compact Account Switcher Pills (scrolls strictly inside the card) */}
                          {accountCount > 1 ? (
                            <div
                              role="tablist"
                              aria-label={`${item.title} accounts`}
                              className="flex w-full min-w-0 max-w-full items-center gap-1.5 overflow-x-auto pb-1 [overscroll-behavior-x:contain]"
                            >
                              {item.accounts.map((acc, idx) => {
                                const isActive = acc.id === activeAccount.id;
                                const pillText =
                                  acc.label || acc.username || `Account ${idx + 1}`;
                                return (
                                  <button
                                    key={acc.id}
                                    type="button"
                                    role="tab"
                                    aria-selected={isActive}
                                    title={
                                      acc.label && acc.username
                                        ? `${acc.label} (${acc.username})`
                                        : pillText
                                    }
                                    onClick={() => selectCardAccount(item.id, acc.id)}
                                    className={`max-w-[140px] shrink-0 truncate rounded-lg border px-2.5 py-1 text-[11px] font-medium transition sm:max-w-[165px] ${
                                      isActive
                                        ? 'border-indigo-400/60 bg-indigo-500/20 text-indigo-100'
                                        : 'border-slate-800 bg-slate-900/70 text-slate-400 hover:border-slate-700 hover:text-slate-200'
                                    }`}
                                  >
                                    {pillText}
                                  </button>
                                );
                              })}
                              {!atAccountLimit ? (
                                <button
                                  type="button"
                                  onClick={() => openQuickAddModal(item)}
                                  title={`Add another account to ${item.title}`}
                                  aria-label={`Add another account to ${item.title}`}
                                  className="inline-flex shrink-0 items-center gap-0.5 rounded-lg border border-dashed border-slate-700 bg-slate-900/40 px-2 py-1 text-[11px] text-slate-400 transition hover:border-indigo-400/50 hover:text-indigo-200"
                                >
                                  <Plus className="h-3 w-3" />
                                </button>
                              ) : null}
                            </div>
                          ) : null}

                          <div className="flex min-w-0 items-center justify-between gap-2 rounded-xl border border-slate-800/90 bg-slate-900/60 px-2.5 py-2 sm:px-3">
                            <div className="min-w-0 flex-1">
                              <div className="flex min-w-0 items-center gap-1.5">
                                <span className="shrink-0 text-[10px] uppercase tracking-wider text-slate-500">
                                  Email / Username
                                </span>
                                {activeAccount.label ? (
                                  <span className="truncate rounded bg-indigo-500/15 px-1.5 py-0.5 text-[9px] font-medium text-indigo-300">
                                    {activeAccount.label}
                                  </span>
                                ) : null}
                              </div>
                              <p className="truncate text-xs text-slate-200">
                                {activeAccount.username}
                              </p>
                            </div>
                            <button
                              type="button"
                              onClick={() =>
                                void copyToClipboard(userCopyKey, activeAccount.username, false)
                              }
                              className="inline-flex shrink-0 items-center gap-1 rounded-lg border border-slate-700 bg-slate-900 px-2 py-1 text-[11px] text-slate-300 hover:bg-slate-800 hover:text-white sm:px-2.5"
                            >
                              {copiedKey === userCopyKey ? (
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

                          <div className="flex min-w-0 items-center justify-between gap-2 rounded-xl border border-slate-800/90 bg-slate-900/60 px-2.5 py-2 sm:px-3">
                            <div className="min-w-0 flex-1">
                              <span className="block text-[10px] uppercase tracking-wider text-slate-500">
                                Password
                              </span>
                              <p className="truncate font-mono text-xs text-white">
                                {isRevealed ? activeAccount.password : '••••••••••••••••'}
                              </p>
                            </div>
                            <div className="flex shrink-0 items-center gap-1">
                              <button
                                type="button"
                                onClick={() => toggleReveal(item.id, activeAccount.id)}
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
                                  void copyToClipboard(pwCopyKey, activeAccount.password, true)
                                }
                                className="inline-flex shrink-0 items-center gap-1 rounded-lg border border-indigo-500/35 bg-indigo-500/15 px-2 py-1 text-[11px] font-medium text-indigo-200 hover:bg-indigo-500/25 sm:px-2.5"
                              >
                                {copiedKey === pwCopyKey ? (
                                  <>
                                    <Check className="h-3 w-3 text-emerald-400" />
                                    <span className="hidden min-[360px]:inline">Copied (30s)</span>
                                    <span className="min-[360px]:hidden">Copied</span>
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

                          {activeAccount.notes ? (
                            <p className="break-words rounded-xl border border-indigo-500/20 bg-indigo-500/[0.04] px-3 py-2 text-[11px] leading-relaxed text-slate-300">
                              {activeAccount.notes}
                            </p>
                          ) : null}

                          {item.notes ? (
                            <p className="break-words rounded-xl border border-slate-800/70 bg-black/30 px-3 py-2 text-[11px] leading-relaxed text-slate-400">
                              {item.notes}
                            </p>
                          ) : null}
                        </div>
                      ) : null}
                    </div>

                    {isDeleting ? (
                      <div className="mt-4 flex flex-wrap items-center justify-between gap-2 rounded-xl border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs">
                        <span className="min-w-0 text-rose-200">
                          {accountCount > 1
                            ? `Delete ${item.title} and all ${accountCount} accounts permanently?`
                            : 'Delete permanently?'}
                        </span>
                        <div className="flex shrink-0 gap-1.5">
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

      {/* Add / Edit Service Card Modal (supports multiple accounts inside one uniform card) */}
      {modalOpen ? (
        <div
          role="dialog"
          aria-modal="true"
          aria-label={editingId ? 'Edit saved service' : 'Add new password'}
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-3 backdrop-blur-sm sm:p-4"
        >
          <div className="max-h-[90dvh] w-full max-w-lg overflow-y-auto rounded-2xl border border-slate-800 bg-slate-950 p-4 shadow-2xl sm:rounded-3xl sm:p-6">
            <div className="flex items-center justify-between">
              <h3 className="text-base font-semibold text-white">
                {editingId ? 'Edit Service & Accounts' : 'Save New Password'}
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
                    placeholder="e.g. Facebook, Google, Chess"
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

              {duplicateServiceMatch ? (
                <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-indigo-500/35 bg-indigo-500/10 px-3.5 py-2.5 text-xs text-indigo-100">
                  <p className="min-w-0 flex-1 leading-relaxed">
                    You already have a <strong className="text-white">{duplicateServiceMatch.title}</strong>{' '}
                    card ({duplicateServiceMatch.accounts.length}{' '}
                    {duplicateServiceMatch.accounts.length === 1 ? 'account' : 'accounts'}). Add this
                    login inside it to keep your vault uniform?
                  </p>
                  <button
                    type="button"
                    onClick={() => switchNewModalToQuickAdd(duplicateServiceMatch)}
                    className="inline-flex shrink-0 items-center gap-1 rounded-lg bg-indigo-600 px-3 py-1.5 text-[11px] font-semibold text-white transition hover:bg-indigo-500"
                  >
                    <UserPlus className="h-3.5 w-3.5" />
                    Add to {duplicateServiceMatch.title}
                  </button>
                </div>
              ) : null}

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

              {/* Accounts List */}
              <div className="space-y-3">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-medium text-slate-300">
                    {form.accounts.length > 1
                      ? `Accounts (${form.accounts.length} / ${MAX_ACCOUNTS_PER_ENTRY})`
                      : 'Account Credentials'}
                  </span>
                  {form.accounts.length < MAX_ACCOUNTS_PER_ENTRY ? (
                    <button
                      type="button"
                      onClick={addAccountRowInForm}
                      className="inline-flex items-center gap-1 text-[11px] font-medium text-indigo-400 hover:text-indigo-300"
                    >
                      <Plus className="h-3.5 w-3.5" />
                      Add Another Account
                    </button>
                  ) : null}
                </div>

                {form.accounts.map((acc, idx) => {
                  const isPwVisible = revealedFormAccountIds.has(acc.id);
                  const isGenOpen = generatorAccountId === acc.id;
                  const accStrength = evaluatePasswordStrength(acc.password);
                  const isConfirmingRemove = confirmRemoveAccountId === acc.id;
                  const isBlankAccount =
                    !acc.label.trim() && !acc.username.trim() && !acc.password && !acc.notes.trim();

                  return (
                    <div
                      key={acc.id}
                      className="space-y-3 rounded-2xl border border-slate-800/90 bg-slate-900/40 p-3.5"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-[11px] font-semibold text-slate-300">
                          {form.accounts.length > 1
                            ? `Account ${idx + 1}${acc.label ? ` · ${acc.label}` : ''}`
                            : 'Primary Account'}
                        </span>
                        {form.accounts.length > 1 ? (
                          isConfirmingRemove ? (
                            <div className="flex items-center gap-1.5 text-[11px]">
                              <span className="text-rose-300">Remove account?</span>
                              <button
                                type="button"
                                onClick={() => removeAccountRowInForm(acc.id)}
                                className="rounded bg-rose-600 px-2 py-0.5 font-semibold text-white hover:bg-rose-500"
                              >
                                Remove
                              </button>
                              <button
                                type="button"
                                onClick={() => setConfirmRemoveAccountId(null)}
                                className="rounded px-1.5 py-0.5 text-slate-400 hover:text-white"
                              >
                                Cancel
                              </button>
                            </div>
                          ) : (
                            <button
                              type="button"
                              onClick={() => {
                                if (isBlankAccount) removeAccountRowInForm(acc.id);
                                else setConfirmRemoveAccountId(acc.id);
                              }}
                              aria-label={`Remove account ${idx + 1}`}
                              className="inline-flex items-center gap-1 rounded-lg px-2 py-0.5 text-[11px] text-slate-400 hover:bg-rose-500/15 hover:text-rose-300"
                            >
                              <Trash2 className="h-3 w-3" />
                              Remove
                            </button>
                          )
                        ) : null}
                      </div>

                      <div className="grid gap-2.5 sm:grid-cols-2">
                        <div>
                          <label
                            className="mb-1 block text-[11px] font-medium text-slate-400"
                            htmlFor={`pw-label-${acc.id}`}
                          >
                            Label (optional)
                          </label>
                          <input
                            id={`pw-label-${acc.id}`}
                            type="text"
                            maxLength={MAX_ACCOUNT_LABEL_LENGTH}
                            autoComplete="off"
                            value={acc.label}
                            onChange={(e) =>
                              updateFormAccount(acc.id, { label: e.target.value })
                            }
                            placeholder={idx === 0 ? 'e.g. Main' : 'e.g. Alt, Second'}
                            className="w-full rounded-xl border border-slate-800 bg-slate-950 px-3 py-2 text-xs text-white placeholder-slate-500 outline-none focus:border-indigo-500"
                          />
                        </div>
                        <div>
                          <label
                            className="mb-1 block text-[11px] font-medium text-slate-400"
                            htmlFor={`pw-user-${acc.id}`}
                          >
                            Email or Username *
                          </label>
                          <input
                            id={`pw-user-${acc.id}`}
                            type="text"
                            required
                            maxLength={200}
                            autoComplete="off"
                            data-1p-ignore="true"
                            data-lpignore="true"
                            value={acc.username}
                            onChange={(e) =>
                              updateFormAccount(acc.id, { username: e.target.value })
                            }
                            placeholder="you@gmail.com"
                            className="w-full rounded-xl border border-slate-800 bg-slate-950 px-3 py-2 text-xs text-white placeholder-slate-500 outline-none focus:border-indigo-500"
                          />
                        </div>
                      </div>

                      <div>
                        <div className="mb-1 flex items-center justify-between">
                          <label
                            className="text-[11px] font-medium text-slate-400"
                            htmlFor={`pw-secret-${acc.id}`}
                          >
                            Password *
                          </label>
                          <button
                            type="button"
                            onClick={() => {
                              const nextOpen = !isGenOpen;
                              setGeneratorAccountId(nextOpen ? acc.id : null);
                              if (nextOpen && !acc.password) {
                                generatePasswordForAccount(acc.id);
                              }
                            }}
                            className="inline-flex items-center gap-1 text-[11px] font-medium text-indigo-400 hover:text-indigo-300"
                          >
                            <Sparkles className="h-3 w-3" />
                            {isGenOpen ? 'Hide Generator' : 'Generate Strong Password'}
                          </button>
                        </div>

                        <div className="relative">
                          <input
                            id={`pw-secret-${acc.id}`}
                            type={isPwVisible ? 'text' : 'password'}
                            required
                            maxLength={512}
                            autoComplete="off"
                            data-1p-ignore="true"
                            data-lpignore="true"
                            value={acc.password}
                            onChange={(e) =>
                              updateFormAccount(acc.id, { password: e.target.value })
                            }
                            placeholder="Enter or generate password"
                            className="w-full rounded-xl border border-slate-800 bg-slate-950 py-2 pl-3 pr-10 font-mono text-xs text-white placeholder-slate-500 outline-none focus:border-indigo-500"
                          />
                          <button
                            type="button"
                            onClick={() => toggleRevealFormAccount(acc.id)}
                            aria-label={isPwVisible ? 'Hide password' : 'Show password'}
                            className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-400 hover:text-white"
                          >
                            {isPwVisible ? (
                              <EyeOff className="h-4 w-4" />
                            ) : (
                              <Eye className="h-4 w-4" />
                            )}
                          </button>
                        </div>

                        {acc.password ? (
                          <div className="mt-2 flex items-center gap-2">
                            <div className="h-1.5 flex-1 overflow-hidden rounded-full bg-slate-800">
                              <div
                                className={`h-full rounded-full ${strengthBarColor(accStrength.score)}`}
                                style={{
                                  width: `${Math.max(15, (accStrength.score / 4) * 100)}%`,
                                }}
                              />
                            </div>
                            <span className="text-[10px] text-slate-400">{accStrength.label}</span>
                          </div>
                        ) : null}

                        {isGenOpen ? (
                          <div className="mt-3 space-y-3 rounded-xl border border-indigo-500/25 bg-indigo-500/[0.06] p-3">
                            <div className="flex items-center justify-between text-[11px]">
                              <span className="text-slate-300">Length: {genLength} chars</span>
                              <button
                                type="button"
                                onClick={() => generatePasswordForAccount(acc.id)}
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

                      {form.accounts.length > 1 || acc.notes ? (
                        <div>
                          <label
                            className="mb-1 block text-[11px] font-medium text-slate-400"
                            htmlFor={`pw-acc-note-${acc.id}`}
                          >
                            Account Note (optional)
                          </label>
                          <input
                            id={`pw-acc-note-${acc.id}`}
                            type="text"
                            maxLength={MAX_ACCOUNT_NOTES_LENGTH}
                            autoComplete="off"
                            value={acc.notes}
                            onChange={(e) =>
                              updateFormAccount(acc.id, { notes: e.target.value })
                            }
                            placeholder="Optional note just for this account…"
                            className="w-full rounded-xl border border-slate-800 bg-slate-950 px-3 py-1.5 text-xs text-white placeholder-slate-500 outline-none focus:border-indigo-500"
                          />
                        </div>
                      ) : null}
                    </div>
                  );
                })}
              </div>

              <div>
                <label className="mb-1 block text-xs font-medium text-slate-300" htmlFor="pw-notes">
                  Shared Service Notes (optional, also encrypted)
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
                  {savingEntry
                    ? 'Encrypting & Saving…'
                    : editingId
                      ? 'Save Changes'
                      : 'Encrypt & Save'}
                </button>
              </div>
            </form>
          </div>
        </div>
      ) : null}

      {/* Quick "Add Account to Existing Service" Modal */}
      {quickAddTarget ? (
        <div
          role="dialog"
          aria-modal="true"
          aria-label={`Add account to ${quickAddTarget.title}`}
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-3 backdrop-blur-sm sm:p-4"
        >
          <div className="max-h-[90dvh] w-full max-w-md overflow-y-auto rounded-2xl border border-slate-800 bg-slate-950 p-4 shadow-2xl sm:rounded-3xl sm:p-6">
            <div className="flex items-center justify-between gap-3">
              <div className="flex min-w-0 items-center gap-2.5">
                <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl border border-indigo-500/25 bg-indigo-500/15 text-xs font-bold uppercase text-indigo-200">
                  {(quickAddTarget.title.trim()[0] ?? '?').toUpperCase()}
                </div>
                <div className="min-w-0">
                  <h3 className="truncate text-sm font-semibold text-white">
                    Add Account to {quickAddTarget.title}
                  </h3>
                  <p className="truncate text-[11px] text-slate-400">
                    Currently {quickAddTarget.accounts.length}{' '}
                    {quickAddTarget.accounts.length === 1 ? 'account' : 'accounts'} in this card
                  </p>
                </div>
              </div>
              <button
                type="button"
                onClick={closeQuickAddModal}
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

            <form
              autoComplete="off"
              onSubmit={(e) => void handleQuickAddAccount(e)}
              className="mt-5 space-y-4"
            >
              <div>
                <label
                  className="mb-1 block text-xs font-medium text-slate-300"
                  htmlFor="qa-label"
                >
                  Account Label (optional)
                </label>
                <input
                  id="qa-label"
                  type="text"
                  maxLength={MAX_ACCOUNT_LABEL_LENGTH}
                  autoComplete="off"
                  value={quickAddForm.label}
                  onChange={(e) =>
                    setQuickAddForm((prev) => ({ ...prev, label: e.target.value }))
                  }
                  placeholder="e.g. Alt, Second, Blitz (defaults to username)"
                  className="w-full rounded-xl border border-slate-800 bg-slate-900 px-3 py-2 text-xs text-white placeholder-slate-500 outline-none focus:border-indigo-500"
                />
              </div>

              <div>
                <label
                  className="mb-1 block text-xs font-medium text-slate-300"
                  htmlFor="qa-username"
                >
                  Email or Username *
                </label>
                <input
                  id="qa-username"
                  type="text"
                  required
                  autoFocus
                  maxLength={200}
                  autoComplete="off"
                  data-1p-ignore="true"
                  data-lpignore="true"
                  value={quickAddForm.username}
                  onChange={(e) =>
                    setQuickAddForm((prev) => ({ ...prev, username: e.target.value }))
                  }
                  placeholder="Enter second username or email"
                  className="w-full rounded-xl border border-slate-800 bg-slate-900 px-3 py-2 text-xs text-white placeholder-slate-500 outline-none focus:border-indigo-500"
                />
              </div>

              <div>
                <div className="mb-1 flex items-center justify-between">
                  <label
                    className="text-xs font-medium text-slate-300"
                    htmlFor="qa-password"
                  >
                    Password *
                  </label>
                  <button
                    type="button"
                    onClick={() => {
                      const nextOpen = !quickAddShowGen;
                      setQuickAddShowGen(nextOpen);
                      if (nextOpen && !quickAddForm.password) {
                        generatePasswordForQuickAdd();
                      }
                    }}
                    className="inline-flex items-center gap-1 text-[11px] font-medium text-indigo-400 hover:text-indigo-300"
                  >
                    <Sparkles className="h-3 w-3" />
                    {quickAddShowGen ? 'Hide Generator' : 'Generate Strong Password'}
                  </button>
                </div>

                <div className="relative">
                  <input
                    id="qa-password"
                    type={quickAddShowPw ? 'text' : 'password'}
                    required
                    maxLength={512}
                    autoComplete="off"
                    data-1p-ignore="true"
                    data-lpignore="true"
                    value={quickAddForm.password}
                    onChange={(e) =>
                      setQuickAddForm((prev) => ({ ...prev, password: e.target.value }))
                    }
                    placeholder="Enter or generate password"
                    className="w-full rounded-xl border border-slate-800 bg-slate-900 py-2 pl-3 pr-10 font-mono text-xs text-white placeholder-slate-500 outline-none focus:border-indigo-500"
                  />
                  <button
                    type="button"
                    onClick={() => setQuickAddShowPw((v) => !v)}
                    aria-label={quickAddShowPw ? 'Hide password' : 'Show password'}
                    className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-400 hover:text-white"
                  >
                    {quickAddShowPw ? (
                      <EyeOff className="h-4 w-4" />
                    ) : (
                      <Eye className="h-4 w-4" />
                    )}
                  </button>
                </div>

                {quickAddForm.password ? (
                  <div className="mt-2 flex items-center gap-2">
                    <div className="h-1.5 flex-1 overflow-hidden rounded-full bg-slate-800">
                      <div
                        className={`h-full rounded-full ${strengthBarColor(quickAddStrength.score)}`}
                        style={{
                          width: `${Math.max(15, (quickAddStrength.score / 4) * 100)}%`,
                        }}
                      />
                    </div>
                    <span className="text-[10px] text-slate-400">{quickAddStrength.label}</span>
                  </div>
                ) : null}

                {quickAddShowGen ? (
                  <div className="mt-3 space-y-3 rounded-xl border border-indigo-500/25 bg-indigo-500/[0.06] p-3">
                    <div className="flex items-center justify-between text-[11px]">
                      <span className="text-slate-300">Length: {genLength} chars</span>
                      <button
                        type="button"
                        onClick={generatePasswordForQuickAdd}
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
                <label
                  className="mb-1 block text-xs font-medium text-slate-300"
                  htmlFor="qa-note"
                >
                  Account Note (optional)
                </label>
                <input
                  id="qa-note"
                  type="text"
                  maxLength={MAX_ACCOUNT_NOTES_LENGTH}
                  autoComplete="off"
                  value={quickAddForm.notes}
                  onChange={(e) =>
                    setQuickAddForm((prev) => ({ ...prev, notes: e.target.value }))
                  }
                  placeholder="Optional note for this account…"
                  className="w-full rounded-xl border border-slate-800 bg-slate-900 px-3 py-2 text-xs text-white placeholder-slate-500 outline-none focus:border-indigo-500"
                />
              </div>

              <div className="flex items-center justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={closeQuickAddModal}
                  className="rounded-xl border border-slate-800 px-4 py-2 text-xs font-medium text-slate-300 hover:bg-slate-900"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={savingEntry}
                  className="inline-flex items-center gap-1.5 rounded-xl bg-indigo-600 px-5 py-2 text-xs font-semibold text-white transition hover:bg-indigo-500 disabled:opacity-50"
                >
                  <UserPlus className="h-3.5 w-3.5" />
                  {savingEntry ? 'Encrypting & Adding…' : `Add to ${quickAddTarget.title}`}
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
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-3 backdrop-blur-sm sm:p-4"
        >
          <div className="max-h-[90dvh] w-full max-w-lg overflow-y-auto rounded-2xl border border-slate-800 bg-slate-950 p-4 shadow-2xl sm:rounded-3xl sm:p-6">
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

                <p className="text-[11px] leading-relaxed text-slate-400">
                  Enable one or both recovery options below—when resetting your Master Passphrase,
                  you can pick <strong className="text-emerald-300">either</strong> option (not both
                  required).
                </p>

                <div className="space-y-3 rounded-2xl border border-slate-800 bg-slate-900/40 p-3.5">
                  <div className="flex items-center justify-between gap-2">
                    <span className="flex items-center gap-1.5 text-xs font-semibold text-white">
                      <KeyRound className="h-4 w-4 text-indigo-300" />
                      Option 1: Personal Recovery Question
                    </span>
                    <input
                      type="checkbox"
                      checked={settingsEnableQuestion}
                      onChange={(e) => setSettingsEnableQuestion(e.target.checked)}
                      className="h-4 w-4 accent-indigo-500"
                    />
                  </div>

                  {settingsEnableQuestion ? (
                    <div className="space-y-3 border-t border-slate-800 pt-3">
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
                          required={settingsEnableQuestion}
                          minLength={5}
                          maxLength={160}
                          value={settingsQuestion}
                          onChange={(e) => setSettingsQuestion(e.target.value)}
                          className="w-full rounded-xl border border-slate-800 bg-slate-950 px-3 py-2 text-xs text-white outline-none focus:border-indigo-500"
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
                          required={settingsEnableQuestion}
                          minLength={MIN_RECOVERY_ANSWER_LENGTH}
                          maxLength={200}
                          autoComplete="off"
                          data-1p-ignore="true"
                          data-lpignore="true"
                          value={settingsAnswer}
                          onChange={(e) => setSettingsAnswer(e.target.value)}
                          placeholder="Enter your recovery answer"
                          className="w-full rounded-xl border border-slate-800 bg-slate-950 px-3 py-2 text-xs text-white placeholder-slate-500 outline-none focus:border-indigo-500"
                        />
                      </div>
                    </div>
                  ) : null}
                </div>

                <div className="space-y-3 rounded-2xl border border-emerald-500/25 bg-emerald-500/[0.04] p-3.5">
                  <div className="flex items-center justify-between gap-2">
                    <span className="flex items-center gap-1.5 text-xs font-semibold text-white">
                      <Smartphone className="h-4 w-4 text-emerald-300" />
                      Option 2: Microsoft Authenticator (6-digit code)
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
                        <div className="w-full min-w-0 flex-1 space-y-1.5 text-[11px] text-slate-400">
                          <p className="text-slate-200">
                            Scan in Microsoft Authenticator (+ → Other account):
                          </p>
                          <div className="flex min-w-0 items-center gap-1.5">
                            <code className="min-w-0 flex-1 truncate rounded-lg border border-slate-800 bg-black/50 px-2 py-1 font-mono text-[10px] text-emerald-300">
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
