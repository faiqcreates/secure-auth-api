# Progress

| Step | Scope | Status |
|---|---|---|
| 1 | Scaffold + CI | ✅ Done |
| 2 | Data layer (Prisma, migration, seed, audit) | ✅ Code done, migration pending (run by owner) |
| 3 | Register + login | ⏳ Next |
| 4 | Sessions (refresh rotation, logout, /me) | — |
| 5 | Account flows (verify, forgot/reset, change password) | — |
| 6 | RBAC, hardening, security tests, README, SECURITY.md | — |

## Step 1: Scaffold + CI (done, branch `feat/step-1-scaffold`)
**Built**
- TypeScript (strict, NodeNext, ESM) with scripts for dev, build, start, typecheck and test. Vitest and Supertest for tests.
- `src/config/env.ts`: Zod-validated config (NODE_ENV, PORT, LOG_LEVEL, CORS_ORIGINS, TRUST_PROXY, RATE_LIMIT_*). Rejects wildcard origins, origins with paths, and http origins in production. Errors name the key, never the value.
- `src/app.ts`: `createApp(env, logger)`. In order: trust proxy (hop count), `x-powered-by` off, pino-http, helmet, exact-match CORS allowlist with credentials, per-IP rate limit, 10 kb strict JSON limit, `GET /api/v1/health`, generic 404 and error handler.
- `src/lib/logger.ts`: pino; redacts auth/cookie headers, set-cookie, and password, token and email fields.
- `src/middleware/errorHandler.ts`: generic 400/413/500 messages. Details go to server logs only, never stacks to clients.
- `src/server.ts`: exits on bad config; graceful shutdown on SIGTERM/SIGINT.
- `neon.ts`: Neon managed auth off (Neon is used only as Postgres).
- `.gitignore` blocks `.env` and `.env.*` and keeps `.env.example`. `.env.example` lists every step-1 key.
- CI (`.github/workflows/ci.yml`): Node 22, read-only permissions, then npm ci, typecheck, test and `npm audit --audit-level=high`. Dependabot updates npm and Actions weekly.

**Tests (26 passing):** health and 404; helmet headers; malformed, non-object and oversized JSON; CORS allow, deny, look-alike and `null` origins; trust proxy (a spoofed X-Forwarded-For cannot dodge the 429); env validation; log redaction.

**Known limits:** CI actions are pinned by tag, not SHA. esbuild's install script was not approved; tools still work.

## Step 2: Data layer (code done, branch `feat/step-2-data-layer`)
**Packages (pinned exact):** `@prisma/client` 7.10.1, `@prisma/adapter-pg` 7.10.1, `argon2` 0.45.3, dev `prisma` 7.10.1. Avoided `prisma@latest` (8.0.0-rc, pre-release).
**Flagged vulnerability:** `prisma` CLI -> `@prisma/config` -> `effect@3.20.0` (high, ReDoS, GHSA-7589-6fvf-x4pw). Dev-only, not in the runtime. Fixed with an npm `overrides` pin to `effect@3.22.6` (same major version, patched). `npm audit` reports 0 vulnerabilities.

**Built**
- `prisma/schema.prisma`: `User` (argon2id hash, role, emailVerifiedAt, passwordChangedAt, failedLoginCount, lockedUntil), `RefreshToken` (SHA-256 `tokenHash`, `familyId`, `replacedById` rotation chain, revokedAt), `VerificationToken` (hashed, purpose, expiresAt, usedAt), `AuditLog` (event enum, nullable userId kept on user delete, ip, userAgent, small JSON metadata). Enums: `Role`, `TokenPurpose`, `AuditEvent`. Indexes on lookups and expiry.
- `prisma.config.ts` (Prisma 7): migrations use `DIRECT_URL`; loads `.env` with Node's built-in `process.loadEnvFile` (no dotenv). The generated client goes to `src/generated/` (gitignored); CI runs `prisma generate` offline.
- `src/config/env.ts`: `DATABASE_URL` is required and must be a postgres URL; production requires `sslmode=require` or stricter.
- `src/lib/prisma.ts`: PrismaClient over `@prisma/adapter-pg`. `src/lib/password.ts`: argon2id with OWASP params (19 MiB, t=2, p=1).
- `src/modules/audit/audit.service.ts`: `createAuditService(db, logger).record(...)`. Validates the event; keeps userId only if it is a UUID and ip only if it is a real IP; strips control characters (log forging) and caps the user agent at 256 chars. Metadata: primitives only, max 20 keys, 200 chars each; drops keys like password/token/email/hash/cookie; redacts JWT- or secret-looking values. A DB failure never throws (it returns false) and logs only the error code.
- `prisma/seed-lib.ts` + `prisma/seed.ts`: the production guard runs first, before any credential is read or connection opened. Admin email and password come from env (password 12–128 chars). The seed is idempotent: a re-run only re-asserts the ADMIN role and never overwrites a password. It never prints credentials.
- `.env.example`: `DATABASE_URL`, `DIRECT_URL`, `SEED_ADMIN_EMAIL`, `SEED_ADMIN_PASSWORD`. npm scripts: `prisma:generate`, `db:migrate`, `db:deploy`, `db:seed`.

**Tests (63 passing, no DB needed):** audit writes and failure handling; malicious input (SQL-ish ids, bad IPs, CRLF in the user agent, secret keys and values, nested objects, `__proto__`, oversize metadata); seed guard (including a real subprocess run with NODE_ENV=production that exits 1); seed validation, argon2id hashing and idempotency; new env rules (missing, non-postgres or whitespace-injected URL, no TLS in production, no secret echo).

**Pending (owner):** run the first migration on Neon (commands are in the step 2 summary). The seed's common-password check arrives with the shared password policy in step 3.

**Known limits:** DB integration tests (with `TEST_DATABASE_URL` on a Neon test branch) are deferred to step 3, where they will cover real flows. Email case-insensitivity depends on the app lower-casing emails (no citext). argon2 and prisma install scripts are not approved under npm allowScripts; argon2 loads from its prebuilt binary and everything works.

## Step 3: Register and login (next)
- Shared password policy (12–128 chars, common-password list), register and login with generic responses and equal timing, lockout, audit events, and DB integration tests on a Neon test branch.
