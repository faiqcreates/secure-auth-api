# Progress

| Step | Scope | Status |
|---|---|---|
| 1 | Scaffold + CI | ✅ Done |
| 2 | Data layer (Prisma, migration, seed, audit) | ⏳ Next |
| 3 | Register + login | — |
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

## Step 2: Data layer (next, not started)
- Add Prisma + @prisma/client (I'll ask before installing).
- `prisma/schema.prisma`: User, RefreshToken, VerificationToken, AuditLog (with role and audit-event enums and indexes), as in the plan.
- Connections: `DATABASE_URL` (pooled, runtime), `DIRECT_URL` (migrations), `TEST_DATABASE_URL` (separate Neon test branch for tests; also a CI secret). Add these to the env schema and `.env.example`.
- First migration on Neon.
- `prisma/seed.ts`: admin email and password come from env; refuses to run when NODE_ENV=production.
- `src/modules/audit/audit.service.ts`: writes security events (no secrets or raw tokens).
- Tests: seed guard, audit writes, env validation for the new keys.
