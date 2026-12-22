# secure-auth-api
**Demo video:** https://youtu.be/FHwiLCFx_X8

A hand-built authentication API (Node 22, TypeScript, Express 5, Prisma, PostgreSQL on Neon). It covers registration, login, sessions, email verification, password reset and role-based access control, and every security decision is written down and tested.

**Status:** all build steps are done (see [PROGRESS.md](PROGRESS.md)). It runs on Render with Neon Postgres and sends email through Brevo (see [Deployment](#deployment)).

**Live API:** https://secure-auth-api-wa89.onrender.com (try [`/api/v1/health`](https://secure-auth-api-wa89.onrender.com/api/v1/health)). It is on Render's free plan, which sleeps after a period of no traffic, so the first request can take about a minute.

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

## Quick start

You need Node 22.9 or later and a PostgreSQL database (a free Neon project works).

```bash
git clone https://github.com/faiqcreates/secure-auth-api.git
cd secure-auth-api
npm ci
cp .env.example .env        # then replace the placeholders (see below)
npm run prisma:generate     # generates the Prisma client into src/generated/
npm run db:deploy           # applies the migrations in prisma/migrations (uses DIRECT_URL)
npm run db:seed             # optional: creates an ADMIN from SEED_ADMIN_EMAIL / SEED_ADMIN_PASSWORD (refuses in production)
npm run dev                 # http://localhost:3000/api/v1/health
```

In `.env`, at minimum set `DATABASE_URL` and `DIRECT_URL` to your Neon pooled and direct connection strings, and set `JWT_SECRET` to 32 random bytes (the command is in `.env.example`). The `CHANGE_ME` placeholders are too short to pass validation, so the server will not start until you replace them. Locally, `MAIL_API_KEY` and `MAIL_FROM` are not used: development always uses the console mock mailer.

| Script | Purpose |
|---|---|
| `npm run dev` | Watch mode with tsx (loads `.env`) |
| `npm run typecheck` | `tsc --noEmit` |
| `npm test` | Vitest + Supertest |
| `npm run build` / `npm start` | Compile to `dist/` and run |
| `npm run db:migrate` / `db:deploy` / `db:seed` | Prisma migrate (dev), migrate deploy, and the admin seed |

### Verify an account in development
In development the mock mailer prints each email to the **server console** instead of sending it:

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
- **Known limits, stated honestly:** no MFA, in-memory rate limits (one instance only), no maximum session age, and access tokens stay valid up to 10 minutes after logout. See [Known limitations](#known-limitations-and-what-i-would-do-next).

## Client notes
- Send refresh, logout and change-password from the browser with `credentials: "include"`, from an allowed origin. Requests without an `Origin` header are refused.
- Serialize refresh calls (one in flight, across tabs). Two parallel refreshes with the same cookie count as token theft and log the user out.
- After a password change, replace the stored access token with the one in the response.

## Deployment

The live instance uses three free services: a **Render** web service (Node), a **Neon** Postgres database, and **Brevo** for transactional email (its HTTPS API, not SMTP).

**Render web service settings**

| Setting | Value |
|---|---|
| Runtime | Node (22.9 or later) |
| Build command | `npm ci --include=dev && npm run prisma:generate && npm run build && npm run db:deploy` |
| Start command | `npm start` |
| Health check path | `/api/v1/health` |

`--include=dev` is needed because `NODE_ENV=production` would otherwise make `npm ci` skip TypeScript and the Prisma CLI, which the build needs. `npm run db:deploy` applies pending migrations through `DIRECT_URL` and never resets data. Render sets `PORT` itself.

**Environment variables** (set in the Render dashboard; never commit values)

- Required in production: `NODE_ENV` (`production`), `DATABASE_URL` (Neon pooled, with `sslmode=require`), `DIRECT_URL` (Neon direct, for migrations), `JWT_SECRET` (32 random bytes), `CORS_ORIGINS` (at least one https origin), `TRUST_PROXY` (1 or more; the number of proxies in front of the app), `APP_BASE_URL` (https), `MAIL_API_KEY` (Brevo API key), `MAIL_FROM` (a sender verified in Brevo).
- Optional, with safe defaults: `LOG_LEVEL`, `JWT_ISSUER`, `JWT_AUDIENCE`, `REFRESH_TOKEN_TTL_DAYS`, `COOKIE_SECURE` (must stay `true`), `RATE_LIMIT_WINDOW_MS`, `RATE_LIMIT_MAX`, `LOCKOUT_THRESHOLD`, `LOCKOUT_MINUTES`, `AUTH_RATE_LIMIT_WINDOW_MS`, `AUTH_RATE_LIMIT_IP_MAX`, `AUTH_RATE_LIMIT_EMAIL_MAX`, `MAIL_RATE_LIMIT_EMAIL_MAX`, `MAIL_DAILY_LIMIT`.
- Not used in production: `SEED_ADMIN_EMAIL`, `SEED_ADMIN_PASSWORD`, `TEST_DATABASE_URL`.

The server validates all of this at boot and refuses to start in production without `sslmode=require`, https origins, a Brevo key and sender, secure cookies, or a `TRUST_PROXY` of at least 1. Error messages name the bad key, never its value.

### Verifying an account on the live API

There is no frontend yet. The verification email links to `APP_BASE_URL/verify-email#token=...`, a page that does not exist, so the link itself will not work. The email also prints the token on its own; send it to the API directly:

```bash
curl -X POST https://secure-auth-api-wa89.onrender.com/api/v1/auth/verify-email \
  -H "Content-Type: application/json" -d '{"token":"<token from the email>"}'
```

Password reset works the same way: take the token from the email and send `{"token":"...","newPassword":"..."}` to `POST /api/v1/auth/reset-password`.

### Creating the first admin

The seed refuses to run when `NODE_ENV=production`, and no API route can grant a role (by design). To create the first admin:

1. Register with `POST /api/v1/auth/register`.
2. Verify the email with the token, as above.
3. In the Neon SQL editor, promote that user:

   ```sql
   UPDATE "User" SET role = 'ADMIN' WHERE email = 'you@example.com';
   ```

The role is read from the database on every request, so the change applies to the next request; no new login is needed.

## Known limitations and what I would do next

- **No frontend.** Email links point to pages that do not exist yet; tokens have to be sent to the API by hand. Next: a small frontend with verify-email and reset-password pages that read the token from the `#fragment`.
- **Cold starts.** The free Render plan sleeps when idle (first request about a minute), and Neon's free compute also scales to zero.
- **Single instance only.** Rate-limit counters live in memory, and emails are sent in the background inside the process, so an email can be lost if the instance stops mid-send. Next: Redis for rate limits and a job queue for email.
- **The daily email cap is global.** `MAIL_DAILY_LIMIT` protects the Brevo quota, but someone spreading requests across many addresses could use it up and delay real users' emails for up to 24 hours. Next: alerting when the cap is hit, and a CAPTCHA on mail-sending routes.
- **No MFA, and no maximum session age.** A refresh family can live indefinitely while it keeps rotating. Next: TOTP or passkeys, and an absolute session lifetime.
- **Access tokens are not revocable.** After logout an access token stays valid for up to 10 minutes. This is the accepted trade-off of short-lived JWTs.
- **Manual operations.** Expired token rows are not cleaned up automatically, roles are changed only in SQL, and there is no alerting on audit events such as `REFRESH_TOKEN_REUSE` or `ROLE_DENIED`. Next: a scheduled cleanup job, an audited admin endpoint to change roles, and alerts.
- **Email deliverability.** Messages may land in spam unless the sender's domain is authenticated (SPF, DKIM, DMARC) in Brevo.
