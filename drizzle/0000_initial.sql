-- MediaVault initial schema (Neon PostgreSQL)
-- Optimized for millions of media rows with composite keyset pagination & atomic quotas.

CREATE EXTENSION IF NOT EXISTS pgcrypto;

DO $$ BEGIN
  CREATE TYPE media_status AS ENUM ('pending', 'active', 'archived', 'deleted');
EXCEPTION WHEN duplicate_object THEN null;
END $$;

DO $$ BEGIN
  CREATE TYPE media_category AS ENUM ('image', 'video', 'file');
EXCEPTION WHEN duplicate_object THEN null;
END $$;

CREATE TABLE IF NOT EXISTS media_items (
  id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id         TEXT NOT NULL,
  r2_key          TEXT NOT NULL UNIQUE,
  thumb_r2_key    TEXT,
  original_name   TEXT NOT NULL,
  mime_type       TEXT NOT NULL,
  verified_mime   TEXT,
  category        media_category NOT NULL,
  file_size       BIGINT NOT NULL CHECK (file_size > 0),
  width           INTEGER,
  height          INTEGER,
  duration_ms     INTEGER,
  status          media_status NOT NULL DEFAULT 'pending',
  deleted_at      TIMESTAMPTZ,
  created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_media_user_status_created
  ON media_items (user_id, status, created_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS idx_media_user_status_cat_created
  ON media_items (user_id, status, category, created_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS idx_media_user_status_size
  ON media_items (user_id, status, file_size DESC, id DESC);

CREATE INDEX IF NOT EXISTS idx_media_purge_deleted
  ON media_items (deleted_at)
  WHERE status = 'deleted';

CREATE INDEX IF NOT EXISTS idx_media_purge_pending
  ON media_items (created_at)
  WHERE status = 'pending';

CREATE TABLE IF NOT EXISTS user_quotas (
  user_id         TEXT PRIMARY KEY,
  used_bytes      BIGINT NOT NULL DEFAULT 0 CHECK (used_bytes >= 0),
  quota_bytes     BIGINT NOT NULL DEFAULT 10737418240 CHECK (quota_bytes > 0),
  updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
