export const DEFAULT_QUOTA_FALLBACK_BYTES = 10_737_418_240; // 10 GB
export const MAX_FILES_PER_BATCH_ONLINE = 100;
export const MAX_FILES_PER_BATCH_OFFLINE = 30;

// Realistic averages used to show users how many more items fit in their remaining quota
export const AVG_PHOTO_BYTES = 2_500_000; // ~2.5 MB (compressed photo)
export const AVG_VIDEO_BYTES = 50_000_000; // ~50 MB (short HD clip)
export const AVG_FILE_BYTES = 5_000_000; // ~5 MB (PDF / document)

export interface UploadCapacitySummary {
  quotaBytes: number;
  cloudUsedBytes: number;
  queuedOfflineBytes: number;
  effectiveUsedBytes: number;
  remainingBytes: number;
  usedPercent: number;
  cloudPercent: number;
  queuedPercent: number;
  isAlmostFull: boolean;
  isFull: boolean;
  estimatedPhotos: number;
  estimatedVideos: number;
  estimatedFiles: number;
}

export function computeUploadCapacity(params: {
  usedBytes: number;
  quotaBytes: number;
  queuedOfflineBytes?: number;
}): UploadCapacitySummary {
  const quotaBytes = Math.max(1, params.quotaBytes);
  const cloudUsedBytes = Math.max(0, params.usedBytes);
  const queuedOfflineBytes = Math.max(0, params.queuedOfflineBytes ?? 0);
  const effectiveUsedBytes = cloudUsedBytes + queuedOfflineBytes;
  const remainingBytes = Math.max(0, quotaBytes - effectiveUsedBytes);

  const cloudPercent = Math.min(100, (cloudUsedBytes / quotaBytes) * 100);
  const queuedPercent = Math.min(100 - cloudPercent, (queuedOfflineBytes / quotaBytes) * 100);
  const usedPercent = Math.min(100, Math.round((effectiveUsedBytes / quotaBytes) * 100));

  return {
    quotaBytes,
    cloudUsedBytes,
    queuedOfflineBytes,
    effectiveUsedBytes,
    remainingBytes,
    usedPercent,
    cloudPercent,
    queuedPercent,
    isAlmostFull: usedPercent >= 80 && remainingBytes > 0,
    isFull: remainingBytes <= 0,
    estimatedPhotos: Math.floor(remainingBytes / AVG_PHOTO_BYTES),
    estimatedVideos: Math.floor(remainingBytes / AVG_VIDEO_BYTES),
    estimatedFiles: Math.floor(remainingBytes / AVG_FILE_BYTES),
  };
}

export interface BatchSelectionPlan<T extends { size: number }> {
  maxBatchFiles: number;
  totalSelectedCount: number;
  totalSelectedBytes: number;
  acceptedFiles: T[];
  skippedForBatchCap: number;
  exceedsBatchCap: boolean;
  exceedsRemainingQuota: boolean;
  quotaBlockedAll: boolean;
}

/**
 * Protects mobile browsers from OOM crashes on massive selections (e.g. 6,000 images)
 * and projects total selected bytes against remaining storage quota upfront.
 */
export function planUploadBatch<T extends { size: number }>(
  files: T[],
  options: { remainingBytes: number | null; isOnline: boolean }
): BatchSelectionPlan<T> {
  const maxBatchFiles = options.isOnline
    ? MAX_FILES_PER_BATCH_ONLINE
    : MAX_FILES_PER_BATCH_OFFLINE;

  const totalSelectedCount = files.length;
  let totalSelectedBytes = 0;
  for (let i = 0; i < files.length; i += 1) {
    totalSelectedBytes += Math.max(0, files[i]!.size);
  }

  if (options.remainingBytes !== null && options.remainingBytes <= 0) {
    return {
      maxBatchFiles,
      totalSelectedCount,
      totalSelectedBytes,
      acceptedFiles: [],
      skippedForBatchCap: 0,
      exceedsBatchCap: totalSelectedCount > maxBatchFiles,
      exceedsRemainingQuota: true,
      quotaBlockedAll: true,
    };
  }

  const exceedsBatchCap = totalSelectedCount > maxBatchFiles;
  const acceptedFiles = exceedsBatchCap ? files.slice(0, maxBatchFiles) : files;
  const skippedForBatchCap = Math.max(0, totalSelectedCount - acceptedFiles.length);

  let acceptedBytes = 0;
  for (let i = 0; i < acceptedFiles.length; i += 1) {
    acceptedBytes += Math.max(0, acceptedFiles[i]!.size);
  }

  const exceedsRemainingQuota =
    options.remainingBytes !== null &&
    (totalSelectedBytes > options.remainingBytes || acceptedBytes > options.remainingBytes);

  return {
    maxBatchFiles,
    totalSelectedCount,
    totalSelectedBytes,
    acceptedFiles,
    skippedForBatchCap,
    exceedsBatchCap,
    exceedsRemainingQuota,
    quotaBlockedAll: false,
  };
}

export function formatEstimatedCount(count: number): string {
  if (count <= 0) return '0';
  return `~${count.toLocaleString('en-US')}`;
}
