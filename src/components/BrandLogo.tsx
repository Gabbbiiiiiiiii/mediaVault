'use client';

interface BrandLogoProps {
  variant?: 'vault' | 'admin';
  size?: 'sm' | 'md';
  className?: string;
}

/**
 * Custom geometric MediaVault emblem (shielded M-vault mark) matching `src/app/icon.svg`.
 */
export function BrandLogo({
  variant = 'vault',
  size = 'md',
  className = '',
}: BrandLogoProps) {
  const isAdmin = variant === 'admin';
  const dim = size === 'sm' ? 'h-9 w-9' : 'h-10 w-10';
  const svgDim = size === 'sm' ? 'h-7 w-7' : 'h-8 w-8';
  const idPrefix = isAdmin ? 'mv-admin' : 'mv-vault';

  return (
    <span
      className={`inline-flex ${dim} shrink-0 items-center justify-center rounded-xl border backdrop-blur-md transition ${
        isAdmin
          ? 'border-emerald-400/35 bg-emerald-950/60 shadow-[0_0_24px_rgba(16,185,129,0.25)] group-hover:border-emerald-300/60 group-hover:shadow-[0_0_28px_rgba(16,185,129,0.4)]'
          : 'border-indigo-400/35 bg-indigo-950/60 shadow-[0_0_24px_rgba(99,102,241,0.28)] group-hover:border-indigo-300/60 group-hover:shadow-[0_0_28px_rgba(99,102,241,0.45)]'
      } ${className}`}
      aria-hidden="true"
    >
      <svg viewBox="0 0 64 64" fill="none" className={svgDim}>
        <defs>
          <linearGradient id={`${idPrefix}-accent`} x1="14" y1="12" x2="50" y2="54" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stopColor={isAdmin ? '#6EE7B7' : '#A5B4FC'} />
            <stop offset="55%" stopColor={isAdmin ? '#10B981' : '#6366F1'} />
            <stop offset="100%" stopColor="#38BDF8" />
          </linearGradient>
        </defs>
        <path
          d="M32 8L51 15.6V31.2C51 43.2 42.9 52.4 32 56C21.1 52.4 13 43.2 13 31.2V15.6L32 8Z"
          fill={isAdmin ? '#051513' : '#0B1020'}
          stroke={`url(#${idPrefix}-accent)`}
          strokeWidth="3.2"
          strokeLinejoin="round"
        />
        <path
          d="M21.5 40V23.5L32 33.5L42.5 23.5V40"
          stroke={`url(#${idPrefix}-accent)`}
          strokeWidth="4"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
        <circle cx="32" cy="42.5" r="2.8" fill={isAdmin ? '#34D399' : '#38BDF8'} />
      </svg>
    </span>
  );
}
