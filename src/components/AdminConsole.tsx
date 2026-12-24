'use client';

import { useCallback, useEffect, useMemo, useState } from 'react';
import type { User } from 'firebase/auth';
import {
  AlertTriangle,
  Ban,
  Calculator,
  CheckCircle2,
  Database,
  DollarSign,
  ExternalLink,
  HardDrive,
  Lock,
  RefreshCw,
  Search,
  ShieldCheck,
  SlidersHorizontal,
  UserCheck,
  Users,
} from 'lucide-react';
import type { AdminOverviewResponse, AdminUserSummary } from '@/lib/admin-handlers';
import {
  fetchAdminOverview,
  updateAdminUserQuota,
  updateAdminUserStatus,
} from '@/lib/api-client';
import { BILLING_CONSTANTS, type BillingHealthStatus } from '@/lib/billing';
import { formatBytes } from '@/lib/client-media';

type AdminTab = 'billing' | 'users';
type UserStatusFilter = 'all' | 'active' | 'banned';

const GB_BYTES = 1024 * 1024 * 1024;
const QUOTA_PRESETS_GB = [1, 5, 10, 25, 50, 100] as const;

function statusBadgeStyle(status: BillingHealthStatus): string {
  if (status === 'billable') {
    return 'border-rose-500/40 bg-rose-500/15 text-rose-300';
  }
  if (status === 'approaching') {
    return 'border-amber-500/40 bg-amber-500/15 text-amber-200';
  }
  return 'border-emerald-500/35 bg-emerald-500/10 text-emerald-300';
}

function statusBadgeLabel(status: BillingHealthStatus): string {
  if (status === 'billable') return 'Billable Overage';
  if (status === 'approaching') return 'Approaching Limit';
  return 'Free Tier ($0)';
}

function barColor(status: BillingHealthStatus): string {
  if (status === 'billable') return 'bg-rose-500';
  if (status === 'approaching') return 'bg-amber-400';
  return 'bg-emerald-500';
}

function formatDateShort(iso: string | null): string {
  if (!iso) return 'Never';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return 'Unknown';
  return d.toLocaleDateString(undefined, { month: 'short', day: 'numeric', year: 'numeric' });
}

export function AdminConsole({ user }: { user: User }) {
  const [data, setData] = useState<AdminOverviewResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [tab, setTab] = useState<AdminTab>('billing');

  // User management filters & inline actions
  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState<UserStatusFilter>('all');
  const [editingUid, setEditingUid] = useState<string | null>(null);
  const [quotaInputGb, setQuotaInputGb] = useState('10');
  const [confirmBanUid, setConfirmBanUid] = useState<string | null>(null);
  const [mutatingUid, setMutatingUid] = useState<string | null>(null);
  const [actionNotice, setActionNotice] = useState<string | null>(null);

  // Interactive Developer Cost Forecaster state
  const [simUsers, setSimUsers] = useState(25);
  const [simAvgGbPerUser, setSimAvgGbPerUser] = useState(2);
  const [simCommercialVercel, setSimCommercialVercel] = useState(false);

  const refreshOverview = useCallback(async () => {
    setRefreshing(true);
    setError(null);
    try {
      const res = await fetchAdminOverview(user);
      setData(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load admin overview');
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, [user]);

  useEffect(() => {
    let cancelled = false;
    fetchAdminOverview(user)
      .then((res) => {
        if (cancelled) return;
        setData(res);
        setError(null);
      })
      .catch((err) => {
        if (cancelled) return;
        setError(err instanceof Error ? err.message : 'Failed to load admin overview');
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });

    return () => {
      cancelled = true;
    };
  }, [user]);

  const filteredUsers = useMemo(() => {
    if (!data) return [];
    const q = search.trim().toLowerCase();
    return data.users.filter((u) => {
      if (statusFilter === 'active' && u.disabled) return false;
      if (statusFilter === 'banned' && !u.disabled) return false;
      if (!q) return true;
      return (
        u.uid.toLowerCase().includes(q) ||
        (u.email?.toLowerCase().includes(q) ?? false) ||
        (u.displayName?.toLowerCase().includes(q) ?? false)
      );
    });
  }, [data, search, statusFilter]);

  // Developer What-If Monthly Cost Forecast
  const forecast = useMemo(() => {
    const totalGb = simUsers * simAvgGbPerUser;
    const billableR2Gb = Math.max(0, totalGb - BILLING_CONSTANTS.R2_FREE_STORAGE_GB);
    const r2Monthly = billableR2Gb * BILLING_CONSTANTS.R2_STORAGE_RATE_PER_GB;

    // Rough estimate: ~400 items per GB * ~1.2 KB metadata+index per row
    const estRows = Math.round(totalGb * 400);
    const estNeonMb = Math.max(12, Math.round((estRows * 1.2) / 1024));
    const neonOverageGb = Math.max(0, (estNeonMb - BILLING_CONSTANTS.NEON_FREE_STORAGE_MB) / 1024);
    const neonMonthly = neonOverageGb > 0 ? Math.max(5, neonOverageGb * BILLING_CONSTANTS.NEON_STORAGE_RATE_PER_GB) : 0;

    const firebaseBillableMau = Math.max(0, simUsers - BILLING_CONSTANTS.FIREBASE_FREE_MAU);
    const firebaseMonthly = firebaseBillableMau * BILLING_CONSTANTS.FIREBASE_MAU_RATE;

    const vercelMonthly = simCommercialVercel ? BILLING_CONSTANTS.VERCEL_PRO_MONTHLY : 0;
    const totalMonthly = r2Monthly + neonMonthly + firebaseMonthly + vercelMonthly;

    return {
      totalGb,
      billableR2Gb,
      r2Monthly,
      estNeonMb,
      neonMonthly,
      firebaseMonthly,
      vercelMonthly,
      totalMonthly,
    };
  }, [simUsers, simAvgGbPerUser, simCommercialVercel]);

  function startEditQuota(u: AdminUserSummary) {
    setEditingUid(u.uid);
    setConfirmBanUid(null);
    setActionNotice(null);
    setQuotaInputGb(String(Number((u.quotaBytes / GB_BYTES).toFixed(2))));
  }

  async function saveQuota(targetUid: string) {
    const parsedGb = Number(quotaInputGb);
    if (!Number.isFinite(parsedGb) || parsedGb < 0.01 || parsedGb > 10_240) {
      setError('Quota must be between 0.01 GB (10 MB) and 10,240 GB (10 TB).');
      return;
    }
    const quotaBytes = Math.round(parsedGb * GB_BYTES);
    setMutatingUid(targetUid);
    setError(null);
    setActionNotice(null);
    try {
      await updateAdminUserQuota(user, targetUid, quotaBytes);
      setEditingUid(null);
      setActionNotice(`Updated quota to ${formatBytes(quotaBytes)}.`);
      await refreshOverview();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to update quota');
    } finally {
      setMutatingUid(null);
    }
  }

  async function toggleBan(u: AdminUserSummary) {
    const nextDisabled = !u.disabled;
    setMutatingUid(u.uid);
    setError(null);
    setActionNotice(null);
    try {
      await updateAdminUserStatus(user, u.uid, nextDisabled);
      setConfirmBanUid(null);
      setActionNotice(
        nextDisabled
          ? `Banned ${u.email ?? u.uid} and revoked active sessions.`
          : `Unbanned ${u.email ?? u.uid}.`
      );
      await refreshOverview();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to update account status');
    } finally {
      setMutatingUid(null);
    }
  }

  return (
    <div className="mx-auto max-w-6xl space-y-6">
      {/* Admin Header */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2.5">
            <h2 className="text-xl font-semibold tracking-tight text-white">
              Admin &amp; Developer Billing Console
            </h2>
            <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-0.5 text-[11px] font-medium text-emerald-300">
              <Lock className="h-3 w-3" />
              User files stay strictly private
            </span>
          </div>
          <p className="text-xs text-slate-400">
            Track live free-tier limits, estimate developer billing across R2 / Neon / Firebase /
            Upstash / Vercel, manage per-user quotas, and revoke abusive accounts.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            disabled={refreshing || loading}
            onClick={() => void refreshOverview()}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-800 bg-slate-900 px-3 py-2 text-xs font-medium text-slate-200 transition hover:bg-slate-800 disabled:opacity-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${refreshing ? 'animate-spin' : ''}`} />
            Refresh
          </button>
        </div>
      </div>

      {error ? (
        <div
          role="alert"
          className="rounded-xl border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-xs text-rose-200"
        >
          {error}
        </div>
      ) : null}

      {actionNotice ? (
        <div className="flex items-center gap-2 rounded-xl border border-emerald-500/35 bg-emerald-500/10 px-4 py-2.5 text-xs text-emerald-200">
          <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-400" />
          <span>{actionNotice}</span>
        </div>
      ) : null}

      {loading || !data ? (
        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
          {Array.from({ length: 4 }).map((_, idx) => (
            <div
              key={idx}
              className="h-28 animate-pulse rounded-2xl border border-slate-800 bg-slate-900/60"
            />
          ))}
        </div>
      ) : (
        <>
          {/* Top 4 KPI Cards */}
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
            <div className="rounded-2xl border border-slate-800 bg-slate-950/80 p-4">
              <div className="flex items-center justify-between text-xs text-slate-400">
                <span>Est. Monthly Dev Bill</span>
                <DollarSign className="h-4 w-4 text-emerald-400" />
              </div>
              <p className="mt-2 text-2xl font-semibold tracking-tight text-white">
                ${data.billing.estimatedMonthlyUsd.toFixed(2)}
                <span className="ml-1 text-xs font-normal text-slate-400">/ mo</span>
              </p>
              <p className="mt-1 text-[11px] text-slate-400">
                Max quota exposure: ${data.billing.maxQuotaExposureMonthlyUsd.toFixed(2)}/mo
              </p>
            </div>

            <div className="rounded-2xl border border-slate-800 bg-slate-950/80 p-4">
              <div className="flex items-center justify-between text-xs text-slate-400">
                <span>Total R2 Storage Used</span>
                <HardDrive className="h-4 w-4 text-indigo-400" />
              </div>
              <p className="mt-2 text-2xl font-semibold tracking-tight text-white">
                {formatBytes(data.summary.totalStoredBytes)}
              </p>
              <p className="mt-1 text-[11px] text-slate-400">
                of 10 GB free · {formatBytes(data.summary.totalAllocatedQuotaBytes)} promised
              </p>
            </div>

            <div className="rounded-2xl border border-slate-800 bg-slate-950/80 p-4">
              <div className="flex items-center justify-between text-xs text-slate-400">
                <span>Registered Accounts</span>
                <Users className="h-4 w-4 text-sky-400" />
              </div>
              <p className="mt-2 text-2xl font-semibold tracking-tight text-white">
                {data.summary.totalUsers}
              </p>
              <p className="mt-1 text-[11px] text-slate-400">
                {data.summary.activeUsers} active · {data.summary.bannedUsers} banned ·{' '}
                {data.summary.monthlyActiveUsers30d} MAU (30d)
              </p>
            </div>

            <div className="rounded-2xl border border-slate-800 bg-slate-950/80 p-4">
              <div className="flex items-center justify-between text-xs text-slate-400">
                <span>Neon DB &amp; Objects</span>
                <Database className="h-4 w-4 text-violet-400" />
              </div>
              <p className="mt-2 text-2xl font-semibold tracking-tight text-white">
                {formatBytes(data.summary.pgDatabaseSizeBytes)}
              </p>
              <p className="mt-1 text-[11px] text-slate-400">
                of 512 MB free · {data.summary.totalMediaItems.toLocaleString()} items
              </p>
            </div>
          </div>

          {/* Live Payment Status + Quota Overcommit Alert */}
          <div className="space-y-3">
            <div
              className={`flex items-start gap-3 rounded-2xl border p-4 text-xs ${
                data.billing.overallStatus === 'billable'
                  ? 'border-rose-500/40 bg-rose-500/10 text-rose-100'
                  : data.billing.overallStatus === 'approaching'
                    ? 'border-amber-500/40 bg-amber-500/10 text-amber-100'
                    : 'border-emerald-500/30 bg-emerald-500/[0.08] text-emerald-100'
              }`}
            >
              {data.billing.overallStatus === 'free' ? (
                <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />
              ) : (
                <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-300" />
              )}
              <div className="space-y-1">
                <p className="font-semibold">Developer Billing Status</p>
                <p className="leading-relaxed opacity-90">{data.billing.nextPaymentTrigger}</p>
              </div>
            </div>

            {data.billing.quotaOvercommitWarning ? (
              <div className="flex items-start gap-3 rounded-2xl border border-amber-500/35 bg-amber-500/10 p-4 text-xs text-amber-100">
                <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-300" />
                <div className="space-y-1">
                  <p className="font-semibold">Quota Overcommit Advisory</p>
                  <p className="leading-relaxed text-amber-200/90">
                    {data.billing.quotaOvercommitWarning}
                  </p>
                </div>
              </div>
            ) : null}
          </div>

          {/* Section Tabs */}
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 pb-3">
            <div className="flex gap-2">
              <button
                type="button"
                onClick={() => setTab('billing')}
                className={`inline-flex items-center gap-2 rounded-lg px-3.5 py-2 text-xs font-medium transition ${
                  tab === 'billing'
                    ? 'bg-indigo-600 text-white'
                    : 'bg-slate-900 text-slate-400 hover:bg-slate-800 hover:text-slate-200'
                }`}
              >
                <DollarSign className="h-3.5 w-3.5" />
                Billing &amp; Free-Tier Quotas
              </button>
              <button
                type="button"
                onClick={() => setTab('users')}
                className={`inline-flex items-center gap-2 rounded-lg px-3.5 py-2 text-xs font-medium transition ${
                  tab === 'users'
                    ? 'bg-indigo-600 text-white'
                    : 'bg-slate-900 text-slate-400 hover:bg-slate-800 hover:text-slate-200'
                }`}
              >
                <Users className="h-3.5 w-3.5" />
                Users &amp; Quotas ({data.users.length})
              </button>
            </div>
            <span className="font-mono text-[11px] text-slate-500">
              Snapshot: {new Date(data.generatedAt).toLocaleTimeString()}
            </span>
          </div>

          {tab === 'billing' ? (
            <div className="space-y-6">
              {/* Service-by-Service Free-Tier & Billing Breakdown */}
              <div className="grid gap-4 md:grid-cols-2">
                {data.billing.services.map((svc) => {
                  const pctBar = Math.min(100, Math.max(0, svc.utilizationPct));
                  return (
                    <div
                      key={svc.id}
                      className="flex flex-col justify-between rounded-2xl border border-slate-800 bg-slate-950/75 p-5"
                    >
                      <div>
                        <div className="flex items-start justify-between gap-3">
                          <div>
                            <div className="flex items-center gap-2">
                              <span className="text-sm font-semibold text-white">
                                {svc.provider}
                              </span>
                              <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] uppercase text-slate-400">
                                {svc.measurementKind === 'live'
                                  ? 'live'
                                  : svc.measurementKind === 'estimated'
                                    ? 'est'
                                    : 'plan'}
                              </span>
                            </div>
                            <p className="mt-0.5 text-xs text-slate-400">{svc.metricName}</p>
                          </div>
                          <span
                            className={`shrink-0 rounded-full border px-2.5 py-0.5 text-[11px] font-medium ${statusBadgeStyle(svc.status)}`}
                          >
                            {statusBadgeLabel(svc.status)}
                          </span>
                        </div>

                        <div className="mt-4 space-y-2">
                          <div className="flex items-baseline justify-between text-xs">
                            <span className="font-medium text-slate-200">{svc.usageDisplay}</span>
                            <span className="font-mono text-[11px] text-slate-400">
                              {svc.measurementKind === 'tier_limit'
                                ? 'Hobby'
                                : `${svc.utilizationPct.toFixed(1)}%`}
                            </span>
                          </div>
                          {svc.measurementKind !== 'tier_limit' ? (
                            <div className="h-2 w-full overflow-hidden rounded-full bg-slate-800">
                              <div
                                className={`h-full rounded-full transition-all ${barColor(svc.status)}`}
                                style={{ width: `${Math.max(pctBar, svc.usedValue > 0 ? 2 : 0)}%` }}
                              />
                            </div>
                          ) : null}
                          <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-400">
                            <span>{svc.freeTierDisplay}</span>
                            <span className="text-slate-300">{svc.remainingDisplay}</span>
                          </div>
                        </div>

                        <p className="mt-3 rounded-xl border border-slate-800/80 bg-slate-900/50 p-3 text-[11px] leading-relaxed text-slate-300">
                          <span className="font-semibold text-slate-200">When you pay: </span>
                          {svc.whenYouPay}
                        </p>
                      </div>

                      <div className="mt-4 flex items-center justify-between border-t border-slate-800/80 pt-3 text-xs">
                        <div>
                          <span className="text-slate-500">Est. current: </span>
                          <span className="font-mono font-semibold text-white">
                            ${svc.estimatedMonthlyUsd.toFixed(2)}/mo
                          </span>
                          <span className="ml-2 text-[11px] text-slate-500">
                            ({svc.overageRateDisplay})
                          </span>
                        </div>
                        <a
                          href={svc.dashboardUrl}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="inline-flex items-center gap-1 text-[11px] font-medium text-indigo-400 hover:text-indigo-300"
                        >
                          Console
                          <ExternalLink className="h-3 w-3" />
                        </a>
                      </div>
                    </div>
                  );
                })}
              </div>

              {/* Storage Breakdown by Status (Active vs Archive vs Trash) */}
              <div className="rounded-2xl border border-slate-800 bg-slate-950/75 p-5">
                <h3 className="text-sm font-semibold text-white">
                  R2 Storage Footprint by Lifecycle Status
                </h3>
                <p className="mt-1 text-xs text-slate-400">
                  Items in Trash still count toward your 10 GB R2 free tier until users delete them
                  forever or the 30-day purge Worker runs.
                </p>
                <div className="mt-4 grid gap-3 sm:grid-cols-4">
                  {(
                    [
                      { key: 'active', label: 'Active Library', tone: 'text-emerald-300' },
                      { key: 'archived', label: 'Archived', tone: 'text-indigo-300' },
                      { key: 'deleted', label: 'In Trash (30d)', tone: 'text-amber-300' },
                      { key: 'pending', label: 'Pending Uploads', tone: 'text-slate-300' },
                    ] as const
                  ).map(({ key, label, tone }) => (
                    <div
                      key={key}
                      className="rounded-xl border border-slate-800 bg-slate-900/50 p-3.5"
                    >
                      <p className="text-[11px] text-slate-400">{label}</p>
                      <p className={`mt-1 text-base font-semibold ${tone}`}>
                        {formatBytes(data.summary.bytesByStatus[key])}
                      </p>
                      <p className="mt-0.5 font-mono text-[11px] text-slate-500">
                        {data.summary.countsByStatus[key].toLocaleString()} items
                      </p>
                    </div>
                  ))}
                </div>
              </div>

              {/* Interactive Developer Cost Forecaster */}
              <div className="rounded-2xl border border-indigo-500/25 bg-gradient-to-br from-slate-950 via-slate-950 to-indigo-950/30 p-5">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div className="flex items-center gap-2.5">
                    <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-indigo-500/15 text-indigo-300 ring-1 ring-indigo-500/30">
                      <Calculator className="h-4 w-4" />
                    </div>
                    <div>
                      <h3 className="text-sm font-semibold text-white">
                        Interactive Developer Cost Forecaster
                      </h3>
                      <p className="text-xs text-slate-400">
                        Simulate user growth to plan exactly when and how much you will pay.
                      </p>
                    </div>
                  </div>
                  <div className="rounded-xl border border-indigo-400/30 bg-indigo-500/10 px-4 py-2 text-right">
                    <p className="text-[10px] uppercase tracking-wider text-indigo-300">
                      Projected Monthly Cost
                    </p>
                    <p className="font-mono text-xl font-semibold text-white">
                      ${forecast.totalMonthly.toFixed(2)}
                      <span className="ml-1 text-xs font-normal text-slate-400">/ mo</span>
                    </p>
                  </div>
                </div>

                <div className="mt-5 grid gap-5 md:grid-cols-2">
                  <div className="space-y-4">
                    <div>
                      <div className="mb-1.5 flex justify-between text-xs">
                        <label htmlFor="sim-users" className="text-slate-300">
                          Projected Users
                        </label>
                        <span className="font-mono font-semibold text-white">
                          {simUsers.toLocaleString()} users
                        </span>
                      </div>
                      <input
                        id="sim-users"
                        type="range"
                        min={1}
                        max={500}
                        step={1}
                        value={simUsers}
                        onChange={(e) => setSimUsers(Number(e.target.value))}
                        className="w-full accent-indigo-500"
                      />
                    </div>

                    <div>
                      <div className="mb-1.5 flex justify-between text-xs">
                        <label htmlFor="sim-gb" className="text-slate-300">
                          Avg Storage Used per User
                        </label>
                        <span className="font-mono font-semibold text-white">
                          {simAvgGbPerUser} GB / user ({forecast.totalGb.toLocaleString()} GB total)
                        </span>
                      </div>
                      <input
                        id="sim-gb"
                        type="range"
                        min={0.5}
                        max={20}
                        step={0.5}
                        value={simAvgGbPerUser}
                        onChange={(e) => setSimAvgGbPerUser(Number(e.target.value))}
                        className="w-full accent-indigo-500"
                      />
                    </div>

                    <label className="flex cursor-pointer items-center gap-2.5 rounded-xl border border-slate-800 bg-slate-900/50 px-3.5 py-2.5 text-xs text-slate-300">
                      <input
                        type="checkbox"
                        checked={simCommercialVercel}
                        onChange={(e) => setSimCommercialVercel(e.target.checked)}
                        className="h-4 w-4 rounded accent-indigo-500"
                      />
                      <span>Include Vercel Pro ($20/mo — required for commercial use)</span>
                    </label>
                  </div>

                  <div className="space-y-2 rounded-xl border border-slate-800 bg-black/35 p-4 font-mono text-xs">
                    <div className="flex justify-between">
                      <span className="text-slate-400">
                        Cloudflare R2 ({forecast.billableR2Gb.toFixed(1)} GB billable &gt;10 GB)
                      </span>
                      <span className="text-white">${forecast.r2Monthly.toFixed(2)}</span>
                    </div>
                    <div className="flex justify-between">
                      <span className="text-slate-400">
                        Neon PostgreSQL (~{forecast.estNeonMb} MB est.)
                      </span>
                      <span className="text-white">${forecast.neonMonthly.toFixed(2)}</span>
                    </div>
                    <div className="flex justify-between">
                      <span className="text-slate-400">Firebase Auth ({simUsers} MAU)</span>
                      <span className="text-white">${forecast.firebaseMonthly.toFixed(2)}</span>
                    </div>
                    <div className="flex justify-between">
                      <span className="text-slate-400">Cloudflare R2 Egress Bandwidth</span>
                      <span className="text-emerald-400">$0.00 (always free)</span>
                    </div>
                    <div className="flex justify-between">
                      <span className="text-slate-400">
                        Vercel ({simCommercialVercel ? 'Pro' : 'Hobby'})
                      </span>
                      <span className="text-white">${forecast.vercelMonthly.toFixed(2)}</span>
                    </div>
                    <div className="mt-2 flex justify-between border-t border-slate-800 pt-2.5 text-sm font-semibold">
                      <span className="text-indigo-200">Estimated Total</span>
                      <span className="text-white">${forecast.totalMonthly.toFixed(2)} / mo</span>
                    </div>
                  </div>
                </div>
              </div>
            </div>
          ) : (
            /* Users & Quotas Tab */
            <div className="space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="relative flex-1 min-w-[220px]">
                  <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500" />
                  <input
                    type="search"
                    value={search}
                    onChange={(e) => setSearch(e.target.value)}
                    placeholder="Search users by email, name, or UID…"
                    className="w-full rounded-xl border border-slate-800 bg-slate-900 py-2 pl-9 pr-3 text-xs text-white placeholder-slate-500 outline-none focus:border-indigo-500"
                  />
                </div>

                <div className="flex gap-1.5">
                  {(
                    [
                      { id: 'all', label: 'All' },
                      { id: 'active', label: 'Active' },
                      { id: 'banned', label: 'Banned' },
                    ] as const
                  ).map((f) => (
                    <button
                      key={f.id}
                      type="button"
                      onClick={() => setStatusFilter(f.id)}
                      className={`rounded-lg px-3 py-1.5 text-xs font-medium transition ${
                        statusFilter === f.id
                          ? 'bg-slate-200 text-slate-950'
                          : 'bg-slate-900 text-slate-400 hover:bg-slate-800 hover:text-slate-200'
                      }`}
                    >
                      {f.label}
                    </button>
                  ))}
                </div>
              </div>

              {data.usersTruncated ? (
                <div className="rounded-xl border border-amber-500/30 bg-amber-500/10 px-4 py-2 text-xs text-amber-200">
                  Showing first 5,000 Firebase accounts.
                </div>
              ) : null}

              {filteredUsers.length === 0 ? (
                <div className="rounded-2xl border border-slate-800 bg-slate-900/30 py-14 text-center text-xs text-slate-400">
                  No matching user accounts found.
                </div>
              ) : (
                <div className="space-y-3">
                  {filteredUsers.map((u) => {
                    const isSelf = u.uid === user.uid;
                    const pct = Math.min(
                      100,
                      Math.round((u.usedBytes / Math.max(1, u.quotaBytes)) * 100)
                    );
                    const isEditing = editingUid === u.uid;
                    const isConfirmingBan = confirmBanUid === u.uid;
                    const isBusy = mutatingUid === u.uid;

                    return (
                      <div
                        key={u.uid}
                        className="rounded-2xl border border-slate-800 bg-slate-950/80 p-4 transition hover:border-slate-700"
                      >
                        <div className="flex flex-wrap items-start justify-between gap-4">
                          <div className="min-w-0 flex-1 space-y-1">
                            <div className="flex flex-wrap items-center gap-2">
                              <span className="truncate text-sm font-semibold text-white">
                                {u.email ?? u.displayName ?? u.uid}
                              </span>
                              {u.isAdmin ? (
                                <span className="rounded-full border border-indigo-400/35 bg-indigo-500/15 px-2 py-0.5 text-[10px] font-semibold text-indigo-300">
                                  Admin
                                </span>
                              ) : null}
                              {isSelf ? (
                                <span className="rounded-full border border-slate-700 bg-slate-800 px-2 py-0.5 text-[10px] text-slate-300">
                                  You
                                </span>
                              ) : null}
                              <span
                                className={`rounded-full border px-2 py-0.5 text-[10px] font-medium ${
                                  u.disabled
                                    ? 'border-rose-500/40 bg-rose-500/15 text-rose-300'
                                    : 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300'
                                }`}
                              >
                                {u.disabled ? 'Banned' : 'Active'}
                              </span>
                            </div>

                            <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-[11px] text-slate-400">
                              <span className="font-mono text-slate-500">UID: {u.uid}</span>
                              <span>Last sign-in: {formatDateShort(u.lastSignInAt)}</span>
                              <span>
                                Items: {u.countsByStatus.active} active ·{' '}
                                {u.countsByStatus.archived} archive · {u.countsByStatus.deleted}{' '}
                                trash
                              </span>
                            </div>

                            {/* Per-User Storage Bar (aggregate only — zero filenames; admins have no User Vault) */}
                            {u.isAdmin ? (
                              <p className="pt-1 text-[11px] text-emerald-300/80">
                                Restricted to Admin Portal · No User Vault storage quota
                              </p>
                            ) : (
                              <div className="pt-2">
                                <div className="mb-1 flex items-center justify-between text-[11px]">
                                  <span className="text-slate-300">
                                    {formatBytes(u.usedBytes)} of {formatBytes(u.quotaBytes)} used
                                  </span>
                                  <span className="font-mono text-slate-400">{pct}%</span>
                                </div>
                                <div className="h-1.5 w-full max-w-md overflow-hidden rounded-full bg-slate-800">
                                  <div
                                    className={`h-full rounded-full ${
                                      pct >= 90 ? 'bg-rose-500' : 'bg-indigo-500'
                                    }`}
                                    style={{ width: `${Math.max(pct, u.usedBytes > 0 ? 2 : 0)}%` }}
                                  />
                                </div>
                              </div>
                            )}
                          </div>

                          {/* Controls */}
                          <div className="flex flex-wrap items-center gap-2">
                            {isSelf || u.isAdmin ? (
                              <span className="rounded-lg border border-emerald-500/25 bg-emerald-500/10 px-3 py-1.5 text-xs font-medium text-emerald-300">
                                Admin Portal Only
                              </span>
                            ) : (
                              <>
                                <button
                                  type="button"
                                  disabled={isBusy}
                                  onClick={() =>
                                    isEditing ? setEditingUid(null) : startEditQuota(u)
                                  }
                                  className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 transition hover:bg-slate-800 disabled:opacity-50"
                                >
                                  <SlidersHorizontal className="h-3.5 w-3.5 text-indigo-400" />
                                  {isEditing ? 'Cancel' : 'Edit Quota'}
                                </button>

                                {isConfirmingBan ? (
                                  <div className="flex items-center gap-1.5 rounded-lg border border-rose-500/40 bg-rose-500/10 p-1">
                                    <button
                                      type="button"
                                      disabled={isBusy}
                                      onClick={() => void toggleBan(u)}
                                      className="rounded-md bg-rose-600 px-2.5 py-1 text-xs font-medium text-white hover:bg-rose-500 disabled:opacity-50"
                                    >
                                      {isBusy
                                        ? 'Working…'
                                        : u.disabled
                                          ? 'Confirm Unban'
                                          : 'Confirm Ban'}
                                    </button>
                                    <button
                                      type="button"
                                      disabled={isBusy}
                                      onClick={() => setConfirmBanUid(null)}
                                      className="rounded-md px-2 py-1 text-xs text-slate-300 hover:bg-slate-800"
                                    >
                                      Cancel
                                    </button>
                                  </div>
                                ) : (
                                  <button
                                    type="button"
                                    disabled={isBusy}
                                    onClick={() => {
                                      setEditingUid(null);
                                      setConfirmBanUid(u.uid);
                                    }}
                                    className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-medium transition disabled:opacity-50 ${
                                      u.disabled
                                        ? 'border-emerald-500/40 bg-emerald-500/15 text-emerald-200 hover:bg-emerald-500/25'
                                        : 'border-rose-500/40 bg-rose-500/10 text-rose-300 hover:bg-rose-500/20'
                                    }`}
                                  >
                                    {u.disabled ? (
                                      <>
                                        <UserCheck className="h-3.5 w-3.5" />
                                        Unban
                                      </>
                                    ) : (
                                      <>
                                        <Ban className="h-3.5 w-3.5" />
                                        Ban
                                      </>
                                    )}
                                  </button>
                                )}
                              </>
                            )}
                          </div>
                        </div>

                        {/* Inline Quota Editor Panel */}
                        {isEditing ? (
                          <div className="mt-4 flex flex-wrap items-center justify-between gap-3 border-t border-slate-800 pt-3.5">
                            <div className="flex flex-wrap items-center gap-1.5">
                              <span className="mr-1 text-[11px] text-slate-400">Presets:</span>
                              {QUOTA_PRESETS_GB.map((gb) => (
                                <button
                                  key={gb}
                                  type="button"
                                  onClick={() => setQuotaInputGb(String(gb))}
                                  className={`rounded-md px-2 py-1 font-mono text-[11px] transition ${
                                    Number(quotaInputGb) === gb
                                      ? 'bg-indigo-600 text-white'
                                      : 'border border-slate-800 bg-slate-900 text-slate-300 hover:bg-slate-800'
                                  }`}
                                >
                                  {gb} GB
                                </button>
                              ))}
                            </div>

                            <div className="flex items-center gap-2">
                              <div className="flex items-center rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1">
                                <input
                                  type="number"
                                  min={0.01}
                                  max={10240}
                                  step={0.5}
                                  value={quotaInputGb}
                                  onChange={(e) => setQuotaInputGb(e.target.value)}
                                  aria-label="Quota in gigabytes"
                                  className="w-20 bg-transparent font-mono text-xs text-white outline-none"
                                />
                                <span className="text-[11px] text-slate-400">GB</span>
                              </div>
                              <button
                                type="button"
                                disabled={isBusy}
                                onClick={() => void saveQuota(u.uid)}
                                className="rounded-lg bg-indigo-600 px-3.5 py-1.5 text-xs font-medium text-white transition hover:bg-indigo-500 disabled:opacity-50"
                              >
                                {isBusy ? 'Saving…' : 'Save Quota'}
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
        </>
      )}
    </div>
  );
}
