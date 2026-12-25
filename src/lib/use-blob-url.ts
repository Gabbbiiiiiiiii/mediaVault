'use client';

import { useEffect, useState } from 'react';

/**
 * Safely manages a `blob:` Object URL lifecycle for offline images, thumbnails, and videos,
 * guaranteeing `URL.revokeObjectURL` runs on blob change or component unmount (prevents mobile Safari leaks)
 * while staying 100% React 19 StrictMode and compiler compliant.
 */
export function useBlobObjectUrl(blob: Blob | null | undefined): string | null {
  const [entry, setEntry] = useState<{ blob: Blob; url: string } | null>(null);

  useEffect(() => {
    if (!blob) return;
    let cancelled = false;
    let createdUrl: string | null = null;

    void Promise.resolve().then(() => {
      if (cancelled) return;
      createdUrl = URL.createObjectURL(blob);
      setEntry({ blob, url: createdUrl });
    });

    return () => {
      cancelled = true;
      if (createdUrl) {
        URL.revokeObjectURL(createdUrl);
        createdUrl = null;
      }
    };
  }, [blob]);

  return blob && entry?.blob === blob ? entry.url : null;
}
