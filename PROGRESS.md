# Progress

| Step | Scope | Status |
|---|---|---|
| 1 | Scaffold + CI | ✅ Done |
| 2 | Data layer (Prisma, migration, seed, audit) | ✅ Code done, migration pending (run by owner) |
| 3 | Register + login | ✅ Code done, DB integration tests pending (run by owner) |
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
- `prisma.config.ts` (Prisma 7): migrations use `env("DIRECT_URL")` (fails fast if missing); loads `.env` with Node's built-in `process.loadEnvFile` (no dotenv; only a missing `.env` is ignored, a malformed one errors). The generated client goes to `src/generated/` (gitignored); CI runs `prisma generate` offline.
- `src/config/env.ts`: `DATABASE_URL` is required and must be a postgres URL; production requires `sslmode=require` or stricter.
- `src/lib/prisma.ts`: PrismaClient over `@prisma/adapter-pg`. `src/lib/password.ts`: argon2id with OWASP params (19 MiB, t=2, p=1).
- `src/modules/audit/audit.service.ts`: `createAuditService(db, logger).record(...)`. Validates the event; keeps userId only if it is a UUID and ip only if it is a real IP; strips control characters (log forging) and caps the user agent at 256 chars. Metadata: primitives only, max 20 keys, 200 chars each; drops keys like password/token/email/hash/cookie; redacts JWT- or secret-looking values. A DB failure never throws (it returns false) and logs only the error code.
- `prisma/seed-lib.ts` + `prisma/seed.ts`: the production guard runs first, before any credential is read or connection opened. Admin email and password come from env (password 12–128 chars). The seed is idempotent: a re-run only re-asserts the ADMIN role and never overwrites a password. It never prints credentials.
- `.env.example`: `DATABASE_URL`, `DIRECT_URL`, `SEED_ADMIN_EMAIL`, `SEED_ADMIN_PASSWORD`. npm scripts: `prisma:generate`, `db:migrate`, `db:deploy`, `db:seed`.

**Tests (63 passing, no DB needed):** audit writes and failure handling; malicious input (SQL-ish ids, bad IPs, CRLF in the user agent, secret keys and values, nested objects, `__proto__`, oversize metadata); seed guard (including a real subprocess run with NODE_ENV=production that exits 1); seed validation, argon2id hashing and idempotency; new env rules (missing, non-postgres or whitespace-injected URL, no TLS in production, no secret echo).

**Pending (owner):** run the first migration on Neon (commands are in the step 2 summary). The seed's common-password check arrives with the shared password policy in step 3.

**Known limits:** DB integration tests (with `TEST_DATABASE_URL` on a Neon test branch) are deferred to step 3, where they will cover real flows. Email case-insensitivity depends on the app lower-casing emails (no citext). argon2 and prisma install scripts are not approved under npm allowScripts; argon2 loads from its prebuilt binary and everything works.

## Step 3: Register and login (code done, branch `feat/step-3-register-login`)
**Package:** `jose` 6.3.1 (pinned exact, MIT, zero dependencies). `npm audit` reports 0 vulnerabilities, both before and after the install.

**Built**
- `src/lib/passwordPolicy.ts` + `commonPasswords.ts`: NFC normalization; 12–128 chars counted in code points; a hand-built common-password list of **804** entries, case-insensitive (provenance and limits in SECURITY.md); a single repeated character is rejected. The seed now uses the same policy.
- `src/lib/password.ts`: `createDummyHash()` (made once at startup through `hashPassword`, so its parameters are the same); `verifyPassword` never throws.
- `src/lib/jwt.ts`: jose HS256, algorithm pinned; iss, aud, exp, sub (UUID) and jti required; 10-min TTL; plus the `issuedBeforePasswordChange` helper for step 4.
- `src/lib/tokens.ts`: 32-byte opaque tokens, SHA-256 hex, a refresh cookie (HttpOnly, SameSite=Strict, `Path=/api/v1/auth`, Secure unless `COOKIE_SECURE=false` outside production).
- `src/modules/auth/`: `.strict()` Zod schemas (no input echoed back); a service with register (hashes first, a duplicate gives the same result) and login (dummy-hash verify for unknown emails, verify even when locked, an atomic failure counter, a conditional lock that never extends, a reset on success, a new refresh token family per login, audit events); routes `POST /auth/register` (202) and `/auth/login` (200 or a generic 401, `Cache-Control: no-store`).
- `src/middleware/rateLimit.ts`: a per-route per-IP limiter plus a per-email limiter keyed on SHA-256 of the normalized email, for every email.
- `src/config/env.ts` + `.env.example`: JWT_*, REFRESH_TOKEN_TTL_DAYS, COOKIE_SECURE (must be true in production), LOCKOUT_*, AUTH_RATE_LIMIT_*, TEST_DATABASE_URL (tests only).
- `createApp(env, logger, { authService })`. `server.ts` wires Prisma, audit, JWT and the dummy hash, and disconnects Prisma on shutdown.
- New `SECURITY.md`.

**Tests (163 passing, 4 DB tests skipped without TEST_DATABASE_URL):** policy edges (11/12/128/129 chars, emoji, NFC, common passwords in any case); argon2 does not truncate at NUL; the dummy hash has the same parameters as a real hash. JWT: `none`, HS512, RS256, wrong iss/aud, expired, tampered, wrong key, non-UUID sub, missing jti, junk. Service (spy-based, no wall-clock): verify runs once, against the dummy hash for unknown emails and against the real hash when locked; a duplicate registration hashes once; lockout triggers, never extends, expires, and resets on success; only the token hash is stored. Routes: identical status, body and header names for unknown, wrong and locked; cookie flags; Secure toggle. Malicious input on both routes: role and id injection, `$ne`/`$gt` operators, arrays, numbers, nulls, SQL-ish, CRLF, oversized fields, an array body, `__proto__`, text/plain, a body over 10 kb. Rate limits: per-IP 429 on both routes; the per-email limit shares a bucket across case and whitespace variants and treats existing and unknown emails the same. Logs contain no password, email, access token or refresh token.

**Pending (owner):** run `tests/auth.int.test.ts` against a Neon test branch (real register, duplicate, login, cookie hash, lockout and audit rows).

**Known limits:** see SECURITY.md (small common-password list, login before email verification until step 5, in-memory rate-limit store, lockout DoS, passwordChangedAt enforced from step 4).
