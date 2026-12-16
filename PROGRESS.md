# Progress

| Step | Scope | Status |
|---|---|---|
| 1 | Scaffold + CI | ✅ Done |
| 2 | Data layer (Prisma, migration, seed, audit) | ⏳ Next |
| 3 | Register + login | — |
| 4 | Sessions (refresh rotation, logout, /me) | — |
| 5 | Account flows (verify, forgot/reset, change password) | — |
| 6 | RBAC, hardening, security tests, README, SECURITY.md | — |

## Step 1 notes
- App factory `createApp(env, logger)` in `src/app.ts`; config in `src/config/env.ts`.
- Neon managed auth turned off in `neon.ts` (Neon is used only as Postgres).
- Tests: 26 passing (routing, helmet, body limits, CORS, trust proxy/rate limit, env validation, log redaction).
- Carried to step 2: DATABASE_URL (pooled), DIRECT_URL (migrations), TEST_DATABASE_URL (Neon test branch, also a CI secret).
