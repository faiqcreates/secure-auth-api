# Project: secure-auth-api
Portfolio project for remote jobs: a hand-built, secure authentication API. Must be secure, tested and explainable.

## Stack
Node 22, TypeScript, Express, Prisma, PostgreSQL on Neon (used only as a database, Neon Auth is OFF), Zod, argon2 (argon2id), jose (JWT), pino (redacted logs), Vitest, Supertest.

## Folder layout
src/app.ts, src/server.ts, src/config/env.ts, src/lib/, src/middleware/, src/modules/auth/, src/modules/users/, src/modules/audit/
prisma/schema.prisma, prisma/seed.ts, tests/, .env.example
API prefix: /api/v1

## Security rules (always follow)
- Never hard-code secrets. All config comes from environment variables, parsed and validated with Zod in src/config/env.ts. Keep .env.example updated with every key and no values.
- Never read, print, edit or commit .env, .env.local or any file with real secrets.
- Validate every body, query and param with Zod using .strict(). Never take role or user id from client input.
- Use Prisma only (parameterized). Never build SQL from strings.
- Hash passwords with argon2id. Password policy: min 12 and max 128 characters, reject very common passwords.
- Never log passwords, tokens or personal data. The logger must redact them.
- Access token: short-lived JWT (10 min), pinned algorithm, check iss, aud and exp, reject tokens issued before passwordChangedAt.
- Refresh token: random, stored only as a SHA-256 hash, sent in an HttpOnly Secure SameSite=Strict cookie scoped to /api/v1/auth, rotated on every use, reuse revokes the whole token family.
- Reset and verification tokens: 32 random bytes, stored hashed, single use, short expiry.
- Add rate limiting, helmet, strict CORS allowlist, JSON body size limit, and configure trust proxy correctly.
- Login, register and forgot-password must give generic responses and similar timing (no user enumeration). A locked account must look like a normal failed login.
- Check authorization on every protected route. Errors to users are generic; details only in server logs. No stack traces in production.
- Seed admin password comes from env; the seed must refuse to run when NODE_ENV=production.
- Flag any dependency with known vulnerabilities. Tell me before installing any new package and say why.

## Working rules
- Plan first and wait for my approval before big changes. Build ONE step at a time, then stop and summarize.
- Small commits with clear messages (feat:, fix:, chore:, test:, docs:). Add tests for every feature, including malicious-input tests.
- After each feature, explain in 5 lines what it does and which attack it blocks, so I can explain it in an interview.
- After each step run: npm run typecheck && npm test.
- Keep README.md, SECURITY.md and PROGRESS.md up to date. SECURITY.md lists threats, mitigations and known limits.
- Look only at the files needed for the task. Keep answers short.
- If something I ask is insecure, say so and suggest the safe way.

## Build order
1 Scaffold + CI. 2 Data layer (Prisma schema, migration, seed, audit service). 3 Register and login. 4 Sessions (refresh rotation, logout, /me). 5 Account flows (verify email, forgot/reset, change password). 6 RBAC, hardening, security tests, README, SECURITY.md.