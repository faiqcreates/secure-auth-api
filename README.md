# secure-auth-api

A hand-built authentication API (Node 22, TypeScript, Express 5, Prisma, PostgreSQL on Neon). It covers registration, login, sessions, email verification, password reset and role-based access control, and every security decision is written down and tested.

**Status:** all six build steps are done (see [PROGRESS.md](PROGRESS.md)). It is not deployed: it still needs a real email provider (see [Deploying later](#deploying-later)).

## The problem

Most apps get authentication from a library or a hosted service, and the details stay hidden: how passwords are stored, how a stolen token is detected, how a login form avoids revealing which emails have accounts. This project builds those pieces by hand and explains each one, as a portfolio piece that shows secure-by-default backend work. Neon is used only as a Postgres database; its managed auth feature is turned off.

## Features

- **Accounts:** register, login, email verification, forgot/reset password, change password.
- **Passwords:** argon2id (OWASP parameters), 12–128 characters, a common-password check, and NFC normalization.
- **Sessions:** a 10-minute JWT access token (algorithm pinned), plus a refresh token in an HttpOnly, SameSite=Strict cookie. The refresh token is stored only as a SHA-256 hash, rotated on every use, and reusing an old one revokes the whole session family.
- **No user enumeration:** login, register and forgot-password give the same response and do the same argon2 work for known and unknown emails. A locked account looks like a wrong password.
- **Brute-force defence:** account lockout that never extends while locked, plus per-IP, per-email and per-user rate limits.
- **RBAC:** `requireRole` reads the role from the database on every request, never from the client or the token. Admins get a paginated user list; any other user gets a 403, and the attempt is written to the audit log.
- **Audit log:** each security event is stored with the user id, IP and user agent. Passwords, tokens and emails are never stored in it.
- **Hardening:** an API-only CSP, strict CORS allowlist, `no-store` on every response, a 10 kb JSON limit, a trust-proxy hop count, and generic errors with no stack traces.
- **Tests:** 413 tests run with no database, and 16 more need a real Postgres test branch (see [Tests](#tests)).

## API

All paths start with `/api/v1`. All bodies are JSON, validated with `.strict()` Zod schemas (unknown fields are a 400).

| Method | Path | Auth | What it does |
|---|---|---|---|
| GET | `/health` | none | Liveness check |
| POST | `/auth/register` | none | `{ email, password }`. Always 202 with the same body |
| POST | `/auth/login` | none | `{ email, password }`. 200 + access token + refresh cookie, or a generic 401 |
| POST | `/auth/refresh` | refresh cookie + allowed Origin | Rotates the cookie, returns a new access token |
| POST | `/auth/logout` | refresh cookie + allowed Origin | Revokes the session family. Always 204 |
| POST | `/auth/verify-email` | none | `{ token }` from the emailed link |
| POST | `/auth/resend-verification` | none | `{ email }`. Always 202 |
| POST | `/auth/forgot-password` | none | `{ email }`. Always 202 |
| POST | `/auth/reset-password` | none | `{ token, newPassword }`. Ends every session |
| POST | `/auth/change-password` | Bearer + allowed Origin | `{ currentPassword, newPassword }`. Keeps this session, ends the others |
| GET | `/users/me` | Bearer | The caller's own safe profile fields |
| GET | `/admin/users` | Bearer, role ADMIN | `?limit=1..100&cursor=<uuid>`. Returns `{ users, nextCursor }` with safe fields only |

## Architecture

```mermaid
flowchart TD
    client["Client<br/>(browser or API tool)"]
    subgraph api["Express API, /api/v1"]
        direction TD
        m1["helmet headers + Cache-Control: no-store"]
        m2["CORS exact-origin allowlist"]
        m3["Global per-IP rate limit"]
        m4["JSON body parser, 10 kb"]
        m5["Per-route limits and Origin check<br/>(per route, where needed)"]
        m6["authenticate: verify JWT, reload user from DB"]
        m7["requireRole: role from DB"]
        m8["Zod .strict() validation"]
        svc["Services: auth, account, users, admin, audit"]
        m1 --> m2 --> m3 --> m4 --> m5 --> m6 --> m7 --> m8 --> svc
    end
    db[("PostgreSQL on Neon<br/>via Prisma")]
    client -- "HTTPS, JSON" --> m1
    svc -- "parameterized queries" --> db
```

Code layout: `src/app.ts` (middleware chain), `src/middleware/` (authenticate, requireRole, rate limits, Origin check, error handler), `src/modules/{auth,account,users,admin,audit}/` (routes, schemas, services), `src/lib/` (JWT, password hashing, tokens, logger, mailer), `prisma/` (schema, migrations, seed).

## Run locally

You need Node 22.9 or later and a PostgreSQL database (a free Neon project works).

```bash
npm ci
cp .env.example .env        # fill in the values; every key is listed there, with no values
npm run prisma:generate     # generates the Prisma client into src/generated/
npm run db:deploy           # applies the migrations in prisma/migrations
npm run db:seed             # optional: creates an ADMIN from SEED_ADMIN_EMAIL / SEED_ADMIN_PASSWORD (refuses in production)
npm run dev                 # http://localhost:3000/api/v1/health
```

| Script | Purpose |
|---|---|
| `npm run dev` | Watch mode with tsx (loads `.env`) |
| `npm run typecheck` | `tsc --noEmit` |
| `npm test` | Vitest + Supertest |
| `npm run build` / `npm start` | Compile to `dist/` and run |
| `npm run db:migrate` / `db:deploy` / `db:seed` | Prisma migrate (dev), migrate deploy, and the admin seed |

### Verify an account in development
There is no real email provider yet. In development the mock mailer prints each email to the **server console**:

```
[dev-mailer] to=a***@example.com subject="Verify your email"
Open this link to verify your email (valid for 24 hours):
http://localhost:5173/verify-email#token=Qm9x...43 chars...
```

Copy the 43 characters after `#token=` and send them:

```bash
curl -X POST http://localhost:3000/api/v1/auth/verify-email \
  -H "Content-Type: application/json" -d '{"token":"<paste the 43 chars>"}'
```

A password reset link works the same way with `{"token":"...","newPassword":"..."}`. The token sits in the URL `#fragment`, so a browser never sends it to a server or in a `Referer` header.

## Tests

```bash
npm run typecheck && npm test
```

- **413 tests run with no database.** Services run against in-memory fakes, and routes are tested end to end through Supertest. They include malicious input on every route: role and id injection, `$ne` operators, arrays, SQL-ish strings, CRLF, `__proto__`, oversized bodies. They also cover the rate limits, the security headers, CORS, broken access control (USER → admin routes, user A → user B's data), and checks that logs and audit rows hold no secrets.
- **16 tests are skipped unless `TEST_DATABASE_URL` is set** to a separate Neon test branch: `auth.int` (4), `sessions.int` (4), `account.int` (5) and `admin.int` (3). They check real Postgres behaviour: refresh and reset races, hashed token rows, and audit rows. Run them with `npm test -- .int.test`. Each file uses its own email domain for its users and cleanup, so the files can run in parallel.
- CI (GitHub Actions) runs typecheck, the tests and `npm audit --audit-level=high` on every push and pull request. Dependabot checks npm and Actions weekly.

## Tech choices

| Choice | Why |
|---|---|
| TypeScript (strict), Express 5 | Express 5 forwards async errors to the error handler, so a rejected promise can never hang a request or leak a stack trace |
| Prisma | Parameterized queries only (no raw SQL in the code) and typed `select` allowlists for every response |
| Zod `.strict()` | One schema per input. Unknown fields are rejected, which blocks mass assignment. Config is validated the same way at boot |
| argon2id | Memory-hard, the current OWASP recommendation for password storage |
| jose | Small, no dependencies, and the algorithm, issuer and audience are pinned on verify |
| Opaque refresh tokens (not JWTs) | They can be revoked, rotated and checked for reuse in the database, and only their hash is stored |
| pino | Fast structured logs with path-based redaction of credentials and emails |
| Vitest + Supertest | Fast unit and HTTP tests. Services take a small DB interface, so most tests need no database |
| Neon Postgres | Managed Postgres with branches, so integration tests can run on a separate test branch instead of the main database |

## Security design

The full threat model, every mitigation, the audit-event list, the OWASP Top 10 review and the known limits are in **[SECURITY.md](SECURITY.md)**. In short:

- **Threat model.** The attackers are anonymous clients and bots, a logged-in user trying to escalate, someone holding a stolen token, a malicious site using the victim's cookies, and someone reading a DB backup or the logs. Every input crossing the client → API boundary is validated, and the role is only ever read from the database.
- **Defences**, matched to those threats: argon2id; hashed and rotated refresh tokens with reuse detection; same responses and argon2 work for every login outcome; lockout plus three kinds of rate limit; SameSite=Strict cookies plus an Origin check; RBAC from the database; strict schemas; Prisma only; an audit log without secrets; and generic errors.
- **Known limits, stated honestly:** no MFA, in-memory rate limits (one instance only), a mock mailer, no maximum session age, and access tokens stay valid up to 10 minutes after logout.

## Client notes
- Send refresh, logout and change-password from the browser with `credentials: "include"`, from an allowed origin. Requests without an `Origin` header are refused.
- Serialize refresh calls (one in flight, across tabs). Two parallel refreshes with the same cookie count as token theft and log the user out.
- After a password change, replace the stored access token with the one in the response.

## Deploying later

It is not deployed yet. Before production:

1. **Email:** add a real email provider behind the `Mailer` interface (`src/lib/mailer.ts`). With `NODE_ENV=production` the server refuses to start on the mock.
2. **Host:** any Node 22 host behind HTTPS works (a container or a PaaS). Run `npm ci && npm run prisma:generate && npm run build`, then `npm run db:deploy` (it uses `DIRECT_URL`), then `npm start`.
3. **Config:** set `NODE_ENV=production`. Production config validation already requires `DATABASE_URL` with `sslmode=require`, https `CORS_ORIGINS` and `APP_BASE_URL`, and `COOKIE_SECURE=true`. You also need a fresh 32-byte `JWT_SECRET`, and `TRUST_PROXY` set to the real number of proxies (usually 1).
4. **Scaling:** before running more than one instance, move the rate-limit counters to a shared store such as Redis.
5. **First admin:** the seed refuses to run in production. Register normally, then set `role = 'ADMIN'` for that user directly in the database.
6. **Operations:** add a scheduled job that deletes expired token rows, and alerting on audit events such as `REFRESH_TOKEN_REUSE` and `ROLE_DENIED`.
