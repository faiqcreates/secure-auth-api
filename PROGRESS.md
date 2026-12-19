# Progress

| Step | Scope | Status |
|---|---|---|
| 1 | Scaffold + CI | ✅ Done |
| 2 | Data layer (Prisma, migration, seed, audit) | ✅ Code done, migration pending (run by owner) |
| 3 | Register + login | ✅ Code done, DB integration tests pending (run by owner) |
| 4 | Sessions (refresh rotation, logout, /me) | ✅ Code done, DB integration tests pending (run by owner) |
| 5 | Account flows (verify, forgot/reset, change password) | ✅ Code done, DB integration tests pending (run by owner) |
| 6 | RBAC, hardening, security tests, README, SECURITY.md | ✅ Code done, `ROLE_DENIED` migration + DB integration tests pending (run by owner) |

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

## Step 4: Sessions (code done, branch `feat/step-4-sessions`)
**Packages:** none added. The Cookie header is parsed by hand (no cookie-parser).

**Built**
- `src/lib/tokens.ts`: `readRefreshCookie` accepts exactly one `refresh_token` of 43 base64url chars and nothing else (duplicates, quotes, oversize all count as missing). `clearRefreshCookie` uses the same attributes as when the cookie was set.
- `auth.service.ts` `refresh`: one interactive `$transaction` that looks up the SHA-256, treats a used or revoked token as reuse (revoke the family + `REFRESH_TOKEN_REUSE` audit), rejects expired tokens, then does an atomic conditional claim (`updateMany … revokedAt null, replacedById null`; 0 rows = lost race = reuse). It then creates the child in the same family and links `replacedById`. Audits are written after commit, and their metadata holds only `reason`/`revokedCount`/`result`. The transaction uses `ROTATION_TX_MAX_WAIT_MS` and `ROTATION_TX_TIMEOUT_MS` (10 s each); a transaction failure (`P2028`) gives the same generic 401.
- `auth.service.ts` `logout`: revokes the whole family, writes a `LOGOUT` audit, and is a no-op for missing or unknown tokens.
- `auth.routes.ts`: `POST /auth/refresh` (200 + rotated cookie; otherwise a generic 401 `Invalid session` + cleared cookie) and `POST /auth/logout` (always 204 + cleared cookie). Both: per-IP limiter → Origin allowlist → empty `.strict()` body → `no-store`.
- `src/middleware/requireOrigin.ts`: exact Origin match against `CORS_ORIGINS`; a missing or `null` Origin gets 403.
- `src/middleware/authenticate.ts`: `Bearer` regex + 2 KB cap, `tokens.verify` (pinned HS256, iss, aud, exp), a user reload, the `issuedBeforePasswordChange` check. Same 401 + `WWW-Authenticate: Bearer` for every failure. Sets `req.auth = { userId, role }` with the role from the DB.
- `src/modules/users/`: `GET /users/me` with an explicit select allowlist, the object rebuilt before it is returned, `no-store`.
- `app.ts` / `server.ts`: mount `/users` when `authenticate` + `usersService` are provided.
- SECURITY.md (new threats + known limits), README (endpoints + client notes).

**Tests (222 passing, 8 DB tests skipped without TEST_DATABASE_URL):** rotation (same family, parent linked and revoked, fresh expiry, one transaction); the old token fails after rotation; reuse revokes the family (and only that family) and audits without secrets; a logged-out token counts as reuse; concurrent refresh (2 and 10 in parallel → at most one success, family revoked); a forced 0-row claim (lost race) issues nothing. Expired, unknown and revoked give the same result. Logout: family revoked, other sessions kept, idempotent, audit failure does not undo it. HTTP: cookie flags; missing, empty, unknown, tampered, short, long, SQL-ish, CRLF, 5 KB, duplicate and wrong-name cookies → the same 401, never reaching the service, and the real session survives. A body on refresh (userId, token, array, `__proto__`) → 400. Wrong, look-alike, path, `null`, missing and scheme-swapped Origin → 403 on both routes. Byte-identical logout responses. Per-IP 429 on refresh and logout. `/me`: safe keys only, no hash, lockout fields, token hash or cookie; 401 for no token, malformed headers, a tampered payload or signature, `alg:none`, the wrong key, expired, the wrong issuer, a pre-`passwordChangedAt` token, a deleted user, and the refresh cookie used as a bearer; a query-string id is ignored.

**Pending (owner):** run `tests/sessions.int.test.ts` (real 5-way refresh race, reuse, logout, passwordChangedAt) and `tests/auth.int.test.ts` against the Neon test branch.

**Known limits:** see SECURITY.md (no absolute max session age, no cleanup of old token rows, a lost race counts as reuse, cookie routes need Origin, the access token lives up to 10 min after logout, families not yet revoked on password change).

## Step 5: Account flows (code done, branch `feat/step-5-account-flows`)
**Packages:** none added. **Schema:** no change and no migration (the `VerificationToken` model, `TokenPurpose` and every audit event already existed from step 2).

**Built**
- `src/lib/mailer.ts`:
  - A `Mailer` interface and `createMockMailer`. It prints to the console in development (recipient masked, link in full, outside pino), does nothing in test, and throws in production, so `server.ts` exits 1.
  - `createBackground`: starts each task on `setImmediate`, after the response. Errors are logged by name and code only.
- `src/modules/account/`:
  - **Schemas:** `.strict()`. Tokens must be exactly 43 base64url chars. New passwords use the shared policy. Errors never echo input.
  - **Service, tokens:** stored as SHA-256, single use through an atomic conditional `updateMany` inside a transaction. Fixed expiry: 24 h for verification, 30 min for reset. Issuing a token voids older ones of the same purpose.
  - **Service, flows:**
    - `verifyEmail`
    - `resendVerification` and `requestPasswordReset`: return at once and do all work in the background.
    - `resetPassword`: pre-checks the token before hashing, then in one transaction sets the hash and `passwordChangedAt`, clears the lockout, marks the email verified, voids every other reset token and revokes every refresh family.
    - `changePassword`: checks the current password, keeps only the family of a live, unrotated refresh cookie of the same user (otherwise revokes all), voids reset tokens, and returns a fresh access token.
  - **Routes:** verify-email, resend-verification, forgot-password, reset-password and change-password.
    - Every route has its own per-IP limiter and sends `no-store`.
    - The mail routes add a per-email limiter (`MAIL_RATE_LIMIT_EMAIL_MAX`).
    - change-password runs Origin check → authenticate → a per-user limiter. Reset clears the cookie, and so does a change that kept no session.
- `auth.service.ts`: login refuses unverified accounts with the same 401, after the same single argon2 verify, without counting a failure. Register calls `onRegistered` (background mail) for new accounts only. The seed admin was already created pre-verified.
- `src/lib/jwt.ts`: access tokens carry a signed `iat_ms` (it must fall inside the `iat` second). `issuedBeforePasswordChange` now compares in milliseconds, which closes the step 4 same-second gap. Tokens without `iat_ms` count as issued at the start of their second.
- `src/middleware/rateLimit.ts`: `userRateLimit` (keyed on the authenticated user id).
- `env.ts` + `.env.example`: `MAIL_RATE_LIMIT_EMAIL_MAX` (default 3) and `APP_BASE_URL` (an origin only, https in production).
- README (endpoints, how to verify an account in development from the console link), SECURITY.md (new threats, mock-mailer limit, other limits).

**Tests (334 passing, 13 DB tests skipped without TEST_DATABASE_URL):**
- **Verification and login:**
  - Register mails a 24 h link with the token in the `#fragment` and stores only the hash. A duplicate sends nothing.
  - Verify works once. Reused, expired, tampered, unknown and wrong-purpose tokens fail. Concurrent verify has one winner.
  - Resend voids the old link, and sends nothing for unknown or verified emails.
  - Unverified login is identical to wrong-password and unknown-email login (same body, one verify, no lockout count).
- **Forgot password:**
  - Does no DB work before returning.
  - Known and unknown emails get the same status, body and header names; only the known one gets mail.
  - A new request voids the old link, and mail failures are contained.
- **Reset:**
  - New hash and lockout cleared; all sessions and old access tokens refused; old password refused, new one accepted.
  - Single use, and other outstanding reset tokens are voided. Expired, tampered and unknown tokens fail without an argon2 hash.
  - A token issued 1 ms before the reset is refused and one issued 1 ms after is accepted (same second).
  - Concurrent resets have one winner. The policy is enforced without burning the token.
- **Change:**
  - The fresh token works and the old one fails. The current session is kept and the others revoked.
  - No cookie, an unknown cookie, another user's cookie or a rotated cookie revokes everything.
  - A wrong current password changes nothing. An outstanding reset link is voided.
  - Missing or bad bearer → 401. Foreign, look-alike, `null` or missing Origin → 403.
- **Malicious input:** wrong-length, padded, CRLF, SQL-ish, array, number and `$ne` tokens; `userId`, `email` and `role` injection; `__proto__`; array bodies; CRLF/Bcc header injection in email; oversize email.
- **Rate limits:** per-IP 429 on every new route; per-email 429 for existing and unknown emails across case and spacing variants; per-user 429 on change-password.
- **No secrets:** logs and audit never hold passwords, tokens or emails.
- **Mailer:** production refusal, including a real `server.ts` subprocess that exits 1; dev output; masking; background errors logged without their message.
- **JWT:** `iat_ms` round-trip and rejection of mismatched values.
- **Env:** new keys.

**Pending (owner):** run `tests/account.int.test.ts` (real hashed tokens, voiding, reset revoking every session, a real 3-way reset race, change keeping one family, audit rows without secrets), plus the step 3/4 integration tests, against the Neon test branch.

**Known limits:** see SECURITY.md:
- The mock mailer: a real provider is needed before production, and the server will not start in production without one.
- Background mail is in-process (lost on restart).
- Two concurrent token requests can leave two valid links.
- No "password changed" notice email.
- Old token rows are not cleaned up.
- The ms-precision check needs synced clocks across instances.

## Step 6: RBAC and hardening (code done, branch `feat/step-6-rbac-hardening`)
**Packages:** none added. `npm audit`: **0 vulnerabilities** (all dependencies, and with `--omit=dev`).
**Schema:** new enum value `AuditEvent.ROLE_DENIED`. Migration `prisma/migrations/20261218120000_add_role_denied` (`ALTER TYPE ... ADD VALUE`), written by hand, **not applied** (owner runs it).

**Built**
- `src/middleware/requireRole.ts`: runs after `authenticate` and reads only `req.auth.role` (loaded from the DB on every request). No `req.auth` → 401 (fails closed). Wrong role → generic 403 + a `ROLE_DENIED` audit row (`requiredRole`, `area` = mount path, `method`; never tokens or request data).
- `src/modules/admin/`: `GET /api/v1/admin/users`.
  - Gate at router level: `no-store` → authenticate → per-user limit (100 per `RATE_LIMIT_WINDOW_MS`, **before** the role check, so a USER can write at most 100 `ROLE_DENIED` rows per window) → `requireRole("ADMIN")`. Unknown `/admin/*` paths answer 401/403, never 404.
  - `.strict()` query: `limit` must be 1–3 plain digits, 1..100 (default 20); `cursor` must be a UUID. Errors never echo input.
  - Keyset pagination (`createdAt`, then `id`), take `limit + 1` to compute `nextCursor`, limit clamped again in the service. It shares the `/me` select allowlist (`PUBLIC_USER_SELECT`) and rebuilds each object (`toPublicUser`).
- `src/app.ts`: helmet tuned for a JSON API (`HELMET_OPTIONS`): CSP `default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`, `X-Frame-Options: DENY`, HSTS 1 year, `no-referrer`, CORP `same-origin`. Global `Cache-Control: no-store`. Mounts `/admin` when `adminService` + `audit` are given. `server.ts` wires them.
- `src/middleware/errorHandler.ts`: `loggableError` logs only the class name and code for Prisma errors, whose messages can repeat query values (such as an email); other errors keep message and stack in the log. Responses are unchanged (generic).
- `prisma/seed-lib.ts` / `seed.ts`: every ADMIN grant (create or promote) writes a `ROLE_CHANGED` audit row (ids and roles only). A re-run on an existing ADMIN changes nothing.
- Reviews:
  - Audit coverage, documented in SECURITY.md. Anonymous denials stay in request logs only, by design.
  - Headers, CORS, body limits, trust proxy and error responses.
  - OWASP Top 10: 21 rows in SECURITY.md. **No high findings.** The fixable mediums were fixed (500 log leak, seed `ROLE_CHANGED`, plus the role gate and `ROLE_DENIED`). The rest are accepted limits with reasons.
- Docs: README rewritten for recruiters (problem, features, API table, Mermaid architecture, run locally, tests, tech choices, security design, deploying later); SECURITY.md final (threat model, mitigations, audit coverage, OWASP table, testing, limits).

**Tests (413 passing, 16 DB tests skipped without TEST_DATABASE_URL):**
- **RBAC** (`rbac.routes.test.ts`):
  - 401 cases: no token, a malformed token, the wrong scheme, `alg:none`, a deleted user.
  - USER → 403 with exactly one `ROLE_DENIED` row (no token, no email in it).
  - Unknown admin paths → 403.
  - `role` in the query, headers or body, and a validly signed JWT with `role: "ADMIN"` → still 403.
  - Demotion and promotion take effect on the next request.
  - The per-user 429 caps `ROLE_DENIED` rows.
- **Admin list:** safe keys only (no hash, lockout or token data, even when set on the row); the select equals the allowlist; cursor paging with no gaps or duplicates; default 20 and cap 100. 18 bad queries → 400 without echo: over the cap, 0, negative, exponent, hex, padded, decimal, huge, SQL, repeated key, bad cursor, `role`, `select`, `include`, brackets, `$ne`, `__proto__`. Other methods → 404.
- **Service** (`admin.service.test.ts`): limit clamping, cursor + skip, `nextCursor`, extra fields from the data layer dropped.
- **Security sweep** (`security.test.ts`):
  - Exact headers on 200, 404 and 401; CORS preflight for allowed and foreign origins; form bodies not parsed.
  - A bare 500 with no stack, path, Prisma code or message in production and development; Prisma errors logged without the email.
  - Broken access control: `/me` ignores another user's id; no `/users/:id`; change-password cannot target another account; `requireRole` fails closed.
  - Mass assignment on all 9 POST routes with 6 kinds of extra field; `__proto__` does not pollute.
  - 11 injection payloads × 6 route fields: never a 500, never echoed, and only strings reach the DB layer.
- **Seed:** `ROLE_CHANGED` on create and promote, none on re-run, no email or password in the rows. `app.test` now expects `X-Frame-Options: DENY`.
- **DB integration** (`admin.int.test.ts`, 3 tests, skipped): a real `ROLE_DENIED` row and its metadata, real paging with safe fields, demotion. It uses its own email domain so other integration files' cleanup cannot delete its rows.

**Pending (owner):** apply the `ROLE_DENIED` migration (dev DB and the Neon test branch), then run all integration tests with `TEST_DATABASE_URL`.

**Known limits:** see SECURITY.md (OWASP table and known limits). New in this step: admin reads are not audited; there is no role-change API (roles change in the DB only); there is no alerting on audit events. Each integration test file uses its own email domain for its users and cleanup, so the files can run in parallel.
