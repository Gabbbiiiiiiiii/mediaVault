# MediaVault

A strictly private, millions-scale media and file vault built with **Next.js (TypeScript)**, **Firebase Auth**, **Neon PostgreSQL (Drizzle ORM)**, **Cloudflare R2**, and **Cloudflare Workers**, hardened end-to-end with the global [`system-security-master`](https://github.com/Gabbbiiiiiiiii/my-system-security-skills) skill pack.

## Architecture

- **Direct-to-R2 Uploads:** Images compress client-side (`browser-image-compression`) before uploading directly to a private Cloudflare R2 bucket via short-lived, size-pinned Presigned PUT URLs.
- **Two-Phase Magic-Byte Verification:** Uploads land as `pending`; `/api/media/complete` verifies actual R2 size and leading binary magic bytes (`src/lib/magic-bytes.ts`) before marking `active`, rejecting spoofed SVG/HTML/executable payloads and refunding quota immediately.
- **Millions-Scale Cursor Pagination:** Neon PostgreSQL composite indexes `(user_id, status, created_at DESC, id DESC)`, `(user_id, status, category, created_at DESC, id DESC)`, and `(user_id, status, file_size DESC, id DESC)` plus atomic `user_quotas` tracking.
- **Instant Archive & 30-Day Trash:** Archiving and soft deleting update PostgreSQL metadata without copying heavy objects; a daily Cloudflare Worker Cron Trigger permanently deletes expired Trash objects (>30 days) and stale `pending` uploads (>24 hours) from R2 and Neon.

## Quick Setup

1. **Install dependencies:**
   ```powershell
   npm install --ignore-scripts
   ```
2. **Configure environment variables:**
   Copy `.env.example` to `.env.local` and fill in your Firebase, Neon PostgreSQL, Cloudflare R2, and Upstash Redis values.
3. **Apply the PostgreSQL schema to Neon:**
   ```powershell
   npm run db:push
   ```
   *(Or run `drizzle/0000_initial.sql` in the Neon SQL Editor.)*
4. **Apply exact-origin CORS to your private R2 bucket:**
   Edit `workers/r2-cors.json` with your production origin, then run:
   ```powershell
   wrangler r2 bucket cors set mediavault-private --file workers/r2-cors.json
   ```
5. **Run locally:**
   ```powershell
   npm run dev
   ```
6. **Deploy the Cloudflare Worker (Thumbnails + Daily 30-Day Hard-Delete Cron):**
   ```powershell
   cd workers/media-worker
   npm install --ignore-scripts
   npx wrangler secret put DATABASE_URL
   npx wrangler secret put WORKER_SHARED_SECRET
   npx wrangler deploy
   ```

## Security Verification

```powershell
npm run typecheck
npm run lint
npm test
npm run build
npm audit --omit=dev
```
