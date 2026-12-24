'use client';

import { useMemo } from 'react';
import { encode } from 'uqr';

/**
 * Pure client-side declarative SVG QR code renderer using zero-dependency `uqr`.
 * Never uses dangerouslySetInnerHTML, never sends secrets to external QR APIs,
 * and degrades safely if given malformed input.
 */
export function LocalQrCode({
  value,
  size = 180,
  label = 'Authenticator QR Code',
}: {
  value: string;
  size?: number;
  label?: string;
}) {
  const rendered = useMemo(() => {
    const trimmed = value.trim();
    if (!trimmed || trimmed.length > 1024) return null;
    try {
      const qr = encode(trimmed, { ecc: 'M', border: 2 });
      const parts: string[] = [];
      for (let y = 0; y < qr.size; y += 1) {
        const row = qr.data[y];
        if (!row) continue;
        for (let x = 0; x < qr.size; x += 1) {
          if (row[x]) {
            parts.push(`M${x},${y}h1v1h-1z`);
          }
        }
      }
      return { modules: qr.size, pathData: parts.join('') };
    } catch {
      return null;
    }
  }, [value]);

  if (!rendered) {
    return (
      <div
        style={{ width: size, height: size }}
        className="inline-flex items-center justify-center rounded-2xl border border-slate-700 bg-slate-900 p-3 text-center text-[11px] text-slate-400"
      >
        QR unavailable — use the manual key instead
      </div>
    );
  }

  return (
    <div className="inline-flex rounded-2xl bg-white p-2.5 shadow-lg ring-1 ring-white/20">
      <svg
        width={size}
        height={size}
        viewBox={`0 0 ${rendered.modules} ${rendered.modules}`}
        role="img"
        aria-label={label}
        shapeRendering="crispEdges"
      >
        <rect width={rendered.modules} height={rendered.modules} fill="#ffffff" />
        <path d={rendered.pathData} fill="#090d16" />
      </svg>
    </div>
  );
}
