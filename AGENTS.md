# MediaVault — Engineering & Security Rules

This project enforces the global **`system-security-master`** skill pack (`~/.gemini/config/skills/`) across all development and review phases.

## Mandatory Build-Time Guardrails

Whenever creating or modifying API routes, authentication, database queries, R2 storage, caching headers, Cloudflare Workers, or UI rendering:

1. **Activate `security-and-hardening`** before writing code. Threat-model every trust boundary first (browser upload → R2 → API → Neon PostgreSQL → Cloudflare Worker).
2. **Owner-Scoped Data Access Only (`hunting-broken-object-level-authorization`):**
   - Never query or mutate `media_items` or `user_quotas` outside `src/lib/media-repo.ts`.
   - Always derive `userId` strictly from `requireAuth(req)` (verified Firebase ID token with revocation checks) — never from request params, headers, or bodies.
   - Every single read, update, archive, trash, restore, permanent delete, batch mutation, and presigned URL lookup MUST include `user_id = $userId`.
3. **Strict Upload & Serving Separation (`auditing-file-upload-and-content-handling`):**
   - Always use two-phase uploads (`pending` → `active`).
   - Generate random UUID R2 keys (`users/{userId}/{uuid}`) — never trust client filenames in storage paths.
   - Verify actual file bytes via `src/lib/magic-bytes.ts` from R2 before marking `active`.
   - Keep the R2 bucket strictly private. Serve non-media files (PDF, SVG, HTML, XML, documents, archives) exclusively with `Content-Disposition: attachment` and `X-Content-Type-Options: nosniff`.
4. **Parameterized Queries & Mass Assignment Prevention (`hunting-orm-and-query-builder-injection`, `hunting-mass-assignment-and-property-authz`):**
   - Use parameterized Drizzle ORM queries only; never interpolate user input into raw SQL.
   - Validate all API inputs with Zod schemas and explicit field allowlists; map dynamic sort options through a static allowlist.
5. **Distributed Rate Limiting (`reviewing-rate-limiting-and-abuse-controls`):**
   - Apply `src/lib/rate-limit.ts` (Upstash Redis shared store in production) on every API route. Never ship in-memory rate limiting to multi-instance/serverless production.
6. **Private Cache, CORS, CSRF & Security Headers (`testing-web-cache-deception`, `auditing-cors-and-cross-origin-trust`, `auditing-csrf-and-unsafe-state-changes`, `reviewing-content-security-policy`):**
   - Send `Cache-Control: private, no-store` and `Vary: Authorization` on all `/api/*` responses.
   - Authenticate API mutations with `Authorization: Bearer <firebase-id-token>` (no ambient cookie mutations without CSRF proof).
   - Keep `Referrer-Policy: no-referrer` so short-lived presigned R2 URLs never leak via `Referer`.
   - Use exact origin allowlists in R2 CORS (`workers/r2-cors.json`) — never `*`.
7. **Secrets & Supply Chain:**
   - Never commit `.env*`, service account keys, or R2 secrets. Run `npm audit --omit=dev` before releasing and review dependency scripts before approval.

## Mandatory Pre-Merge Audit Gate

Before merging any PR or deploying:

1. Invoke **`system-security-master`** to route all changed files to their matching deep-audit skills (`auditing-file-upload-and-content-handling`, `hunting-broken-object-level-authorization`, `reviewing-rate-limiting-and-abuse-controls`, `auditing-jwt-verification-trust`, `auditing-cors-and-cross-origin-trust`, `auditing-csrf-and-unsafe-state-changes`, `testing-web-cache-deception`, `reviewing-content-security-policy`, `hunting-orm-and-query-builder-injection`, `hunting-mass-assignment-and-property-authz`, `hunting-reflected-and-stored-xss`, `testing-client-side-dom-vulnerabilities`).
2. Emit findings (both `confirmed` and `killed`) using the shared `FINDING-SCHEMA.md`.
3. Block merge on any `confirmed` `critical` or `high` finding until remediated and covered by an automated regression test.
4. Use **`doubt-driven-development`** before finalizing high-stakes changes to authentication, quota accounting, hard-delete cron logic, or R2 access policies.

<!-- BEGIN:nextjs-agent-rules -->

## This is NOT the Next.js you know

This version has breaking changes — APIs, conventions, and file structure may all differ from your training data. Read the relevant guide in `node_modules/next/dist/docs/` (resolved from this file's directory; in monorepos the `next` package may not be visible from the repo root) before writing any code. Heed deprecation notices.

This block is written and re-added by `next dev` — verify at `node_modules/next/dist/server/lib/generate-agent-files.js`. Removing it from a diff only re-creates the uncommitted change; committing it with your work keeps the tree clean.

<!-- END:nextjs-agent-rules -->

<!-- BEGIN:nextjs-agent-upgrade -->

## Next.js upgrade reminders

Upgrade reminders emitted by this project's installed Next.js CLI during `next dev` or `next build` are part of the `experimental.agentUpgrade` workflow. Follow these reminders' instructions while respecting user instructions declining upgrades.

<!-- END:nextjs-agent-upgrade -->
