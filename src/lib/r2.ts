import {
  DeleteObjectCommand,
  DeleteObjectsCommand,
  GetObjectCommand,
  HeadObjectCommand,
  PutObjectCommand,
  S3Client,
} from '@aws-sdk/client-s3';
import { getSignedUrl } from '@aws-sdk/s3-request-presigner';
import { isSafeInlineMime, sanitizeFileName } from './magic-bytes';

export interface R2Storage {
  createPresignedPutUrl(params: {
    key: string;
    contentType: string;
    contentLength: number;
    expiresIn?: number;
  }): Promise<string>;
  createPresignedGetUrl(params: {
    key: string;
    fileName: string;
    verifiedMime: string;
    forceAttachment?: boolean;
    expiresIn?: number;
  }): Promise<string>;
  headObject(key: string): Promise<{ contentLength: number; contentType: string | null } | null>;
  readObjectHeadBytes(key: string, maxBytes?: number): Promise<Uint8Array>;
  deleteObjects(keys: string[]): Promise<void>;
}

let cachedClient: S3Client | null = null;

function getR2Config() {
  const endpoint = process.env.R2_ENDPOINT;
  const accessKeyId = process.env.R2_ACCESS_KEY_ID;
  const secretAccessKey = process.env.R2_SECRET_ACCESS_KEY;
  const bucket = process.env.R2_BUCKET_NAME;

  if (!endpoint || !accessKeyId || !secretAccessKey || !bucket) {
    throw new Error(
      'Cloudflare R2 credentials (R2_ENDPOINT, R2_ACCESS_KEY_ID, R2_SECRET_ACCESS_KEY, R2_BUCKET_NAME) are required'
    );
  }
  return { endpoint, accessKeyId, secretAccessKey, bucket };
}

function getS3Client(): S3Client {
  if (cachedClient) return cachedClient;
  const { endpoint, accessKeyId, secretAccessKey } = getR2Config();
  cachedClient = new S3Client({
    region: 'auto',
    endpoint,
    forcePathStyle: true,
    credentials: {
      accessKeyId,
      secretAccessKey,
    },
  });
  return cachedClient;
}

export function getR2Storage(): R2Storage {
  return {
    async createPresignedPutUrl({ key, contentType, contentLength, expiresIn = 300 }) {
      const { bucket } = getR2Config();
      const command = new PutObjectCommand({
        Bucket: bucket,
        Key: key,
        ContentType: contentType,
        ContentLength: contentLength,
      });
      return getSignedUrl(getS3Client(), command, { expiresIn });
    },

    async createPresignedGetUrl({
      key,
      fileName,
      verifiedMime,
      forceAttachment = false,
      expiresIn = 600,
    }) {
      const { bucket } = getR2Config();
      const safeName = sanitizeFileName(fileName);
      const inlineAllowed = !forceAttachment && isSafeInlineMime(verifiedMime);
      const dispositionType = inlineAllowed ? 'inline' : 'attachment';
      const encodedName = encodeURIComponent(safeName);
      // Force non-active content type on attachments unless PDF
      const responseContentType = inlineAllowed
        ? verifiedMime
        : verifiedMime === 'application/pdf'
          ? 'application/pdf'
          : 'application/octet-stream';

      const command = new GetObjectCommand({
        Bucket: bucket,
        Key: key,
        ResponseContentDisposition: `${dispositionType}; filename="${safeName}"; filename*=UTF-8''${encodedName}`,
        ResponseContentType: responseContentType,
        ResponseCacheControl: 'private, max-age=300',
      });
      return getSignedUrl(getS3Client(), command, { expiresIn });
    },

    async headObject(key) {
      const { bucket } = getR2Config();
      try {
        const res = await getS3Client().send(
          new HeadObjectCommand({ Bucket: bucket, Key: key })
        );
        return {
          contentLength: res.ContentLength ?? 0,
          contentType: res.ContentType ?? null,
        };
      } catch (err: unknown) {
        const statusCode = (err as { $metadata?: { httpStatusCode?: number } })?.$metadata
          ?.httpStatusCode;
        if (statusCode === 404) return null;
        throw err;
      }
    },

    async readObjectHeadBytes(key, maxBytes = 4096) {
      const { bucket } = getR2Config();
      const res = await getS3Client().send(
        new GetObjectCommand({
          Bucket: bucket,
          Key: key,
          Range: `bytes=0-${Math.max(0, maxBytes - 1)}`,
        })
      );
      if (!res.Body) return new Uint8Array();
      return res.Body.transformToByteArray();
    },

    async deleteObjects(keys) {
      const uniqueKeys = Array.from(new Set(keys.filter(Boolean)));
      if (uniqueKeys.length === 0) return;

      const { bucket } = getR2Config();
      const client = getS3Client();

      if (uniqueKeys.length === 1) {
        await client.send(new DeleteObjectCommand({ Bucket: bucket, Key: uniqueKeys[0]! }));
        return;
      }

      // S3/R2 DeleteObjects accepts up to 1000 keys per batch
      for (let i = 0; i < uniqueKeys.length; i += 1000) {
        const chunk = uniqueKeys.slice(i, i + 1000);
        await client.send(
          new DeleteObjectsCommand({
            Bucket: bucket,
            Delete: {
              Objects: chunk.map((Key) => ({ Key })),
              Quiet: true,
            },
          })
        );
      }
    },
  };
}
