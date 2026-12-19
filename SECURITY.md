# Security

Threat model, mitigations, the OWASP Top 10 review, and known limits. Everything listed as a mitigation is implemented in `src/` and covered by tests in `tests/`, except where a row says otherwise.

## Threat model

**Assets**
- Password hashes, refresh tokens, verification and reset tokens (stored only as hashes).
- Access tokens (short-lived JWTs held by the client).
- User personal data: email address, account state.
- The ADMIN role, which can list every user.
- The audit log (the record of what happened).

**Actors**
- Anonymous internet clients, including credential-stuffing bots.
- A logged-in USER trying to reach admin features or other users' data.
- An attacker holding a stolen token (from XSS on the front end, a leaked log, or a stolen device).
- A malicious website trying to use the victim's cookies (CSRF).
- Someone with read access to a database backup or the logs.

**Trust boundaries**
- Client → API: every body, query, param, header and cookie is untrusted. It is validated with `.strict()` Zod schemas or a fixed format before use.
- API → database: Prisma only (parameterized), with explicit `select` allowlists for anything returned to a client.
- Reverse proxy → API: `X-Forwarded-For` is trusted only for the configured hop count (`TRUST_PROXY`).
- API → email: links are built from `APP_BASE_URL` (config), never from request headers.

**Out of scope:** the front end (XSS defences there decide how safe the access token is in the browser), TLS termination (done by the hosting platform), infrastructure and DDoS protection, and the real email provider (not built yet).

## Threats and mitigations

| Threat | Mitigation | Where |
|---|---|---|
| Password database leak | argon2id (19 MiB, t=2, p=1, OWASP baseline); no NUL-byte truncation | `src/lib/password.ts` |
| Weak or common passwords | 12–128 chars counted in code points after NFC; hand-built common-password list (see limits); a single repeated character is rejected | `src/lib/passwordPolicy.ts` |
| User enumeration (register) | Always 202 with the same body; a duplicate email still pays for one argon2 hash; no tokens on register | `auth.service.ts`, `auth.routes.ts` |
| User enumeration (login) | Unknown email, wrong password and locked account all return the same 401 body and headers. An unknown email is verified against a dummy hash made once at startup with the same argon2 parameters; a locked account still runs verify | `auth.service.ts` |
| Online brute force | Lockout after `LOCKOUT_THRESHOLD` failures for `LOCKOUT_MINUTES`. Attempts while locked never extend the lock, which bounds how long an attacker can keep a victim locked out. A success resets the counter. The lock is set with a conditional update, so concurrent failures cannot push the end time out | `auth.service.ts` |
| Distributed guessing / credential stuffing | Per-route per-IP limiter plus a per-email limiter keyed on SHA-256 of the normalized email, applied to every email whether or not the account exists | `src/middleware/rateLimit.ts` |
| JWT forgery or confusion | HS256 pinned (`none`, HS512 and RS256 are rejected); iss, aud, exp, sub (UUID) and jti required; 10-min TTL; claims are sub/iss/aud/iat/iat_ms/exp/jti only | `src/lib/jwt.ts` |
| Refresh token theft (XSS, DB leak) | 32 random bytes in an HttpOnly, SameSite=Strict cookie scoped to `Path=/api/v1/auth`; the DB stores only its SHA-256 | `src/lib/tokens.ts` |
| Mass assignment, injection, prototype pollution | Zod `.strict()` on every body and on the admin query; role and id are never read from input; Prisma only; errors never echo input or unknown key names. Step 6 adds a sweep test: every write route rejects `role`, `id`, `userId`, `emailVerifiedAt`, `passwordHash` and lockout fields, and `__proto__` does not pollute `Object.prototype` | `*.schemas.ts`, `tests/security.test.ts` |
| Stolen refresh token replayed | Rotated on every use. A used or revoked token presented again revokes the whole family and writes a `REFRESH_TOKEN_REUSE` audit event. Unknown, expired, revoked and reused tokens all get the same 401, and the cookie is cleared | `auth.service.ts` (`refresh`) |
| Refresh race (two requests, one token) | The rotation runs in one interactive transaction with a conditional claim (`UPDATE … WHERE revokedAt IS NULL AND replacedById IS NULL`). Postgres makes a concurrent claim wait, then match 0 rows, so only one can win, and the loser is treated as reuse. The transaction has explicit limits (10 s to start, 10 s to run). If it cannot start or times out, the refresh fails closed: no tokens, the same 401 and cleared cookie as any bad token, and only the error code in the server log. The cost is that a database stall can force a user to log in again | `auth.service.ts` (`rotate`, `refresh`) |
| CSRF on cookie routes | SameSite=Strict, plus an exact Origin allowlist check on `/auth/refresh`, `/auth/logout` and `/auth/change-password` (a missing or `null` Origin is refused) before the cookie is read | `src/middleware/requireOrigin.ts` |
| Cookie tossing / malformed cookie | The cookie is parsed by hand: exactly one `refresh_token`, exactly 43 base64url chars, or it is treated as missing (no DB lookup) | `src/lib/tokens.ts` (`readRefreshCookie`) |
| Session not ended on logout | Logout revokes the whole family and clears the cookie. It is idempotent: always 204 | `auth.service.ts` (`logout`) |
| Forged, expired or stale access token | `authenticate` requires `Bearer <jwt>` (max 2 KB), verifies it with the pinned algorithm, iss, aud and exp, then reloads the user. A token issued before `passwordChangedAt`, or for a deleted user, is refused. Every failure gives the same 401 + `WWW-Authenticate: Bearer` | `src/middleware/authenticate.ts` |
| Privilege escalation (USER → ADMIN) | `requireRole("ADMIN")` reads only `req.auth.role`, which `authenticate` loads from the database on every request. A `role` in the query, body, a header or even a validly signed JWT claim is ignored (tested). A demotion or promotion takes effect on the next request with the same token. Without `req.auth` it fails closed (401) | `src/middleware/requireRole.ts` |
| Admin route discovery | The role gate is mounted at router level, so every `/api/v1/admin/*` path, including unknown ones, answers 401 or 403 to non-admins, never 404 | `admin.routes.ts` |
| Data leak from /me and /admin/users | One explicit Prisma `select` allowlist (id, email, role, emailVerifiedAt, createdAt) shared by both, and each object is rebuilt before it is returned. Never the hash, lockout state or token rows. The /me id comes only from the verified token; there is no `/users/:id` route | `users.service.ts`, `admin.service.ts` |
| Bulk scraping through the admin list | Page size capped at 100 (route schema, and clamped again in the service), keyset (cursor) pagination with a stable order, a per-user limit of 100 admin requests per `RATE_LIMIT_WINDOW_MS`, and strict query validation (unknown keys, arrays, operators and non-UUID cursors are 400) | `admin.schemas.ts`, `admin.service.ts`, `admin.routes.ts` |
| Audit-table flooding by a USER | The per-user limiter runs **before** the role check, so one account can write at most 100 `ROLE_DENIED` rows per window (tested) | `admin.routes.ts` |
| Secrets in logs or audit | pino redaction; audit metadata drops sensitive keys and secret-looking values; emails are never written to the audit log. A 500 on a Prisma error logs only the error class and code, because Prisma messages can repeat query values such as an email | `logger.ts`, `audit.service.ts`, `errorHandler.ts` (`loggableError`) |
| Internals leaked in errors | One generic body per class of error (400, 404, 413, 500). No stack, message, file path or Prisma code reaches the client, in production or development (tested) | `src/middleware/errorHandler.ts` |
| Browser-side attacks on API responses | helmet tuned for a JSON API: `Content-Security-Policy: default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`, `X-Frame-Options: DENY`, HSTS (1 year, includeSubDomains), `nosniff`, `Referrer-Policy: no-referrer`, `Cross-Origin-Resource-Policy: same-origin`, no `X-Powered-By` | `src/app.ts` (`HELMET_OPTIONS`) |
| Sensitive responses cached by a browser or proxy | `Cache-Control: no-store` on every response (including 404, 401, 403 and 429) | `src/app.ts` |
| Cross-origin reads | Exact-match CORS allowlist with credentials; methods GET and POST only; headers Content-Type and Authorization only. Unknown, look-alike and `null` origins get no CORS headers | `src/app.ts` |
| Oversized or odd bodies | JSON only (10 kb, strict: object or array root). Form and text bodies are never parsed, so they cannot carry fields | `src/app.ts` |
| Spoofed client IP | `trust proxy` is a hop count (`TRUST_PROXY`, default 0), so `X-Forwarded-For` is ignored unless a known number of proxies sits in front | `src/app.ts`, `env.ts` |
| Account takeover with an unproven email | Login refuses unverified accounts with the same 401 as a wrong password, after the same single argon2 verify. A correct password on an unverified account does not count toward lockout | `auth.service.ts` (`login`) |
| Stolen or leaked verification/reset tokens | 32 random bytes, only the SHA-256 is stored, single use via an atomic conditional `UPDATE … WHERE usedAt IS NULL AND expiresAt > now` (concurrent use: one winner). Verification expires in 24 h, reset in 30 min. A new request voids older tokens of the same purpose; a successful reset or a password change voids every other outstanding reset token. Purposes never mix. Links carry the token in the URL `#fragment`, which browsers never send to servers or in `Referer` | `account.service.ts` |
| User enumeration (forgot password, resend verification) | Always 202 with the same body. The user lookup, token and mail all run in the background after the response is decided, so known and unknown emails take the same time. A background failure is logged by error name/code only | `account.routes.ts`, `src/lib/mailer.ts` (`createBackground`) |
| Mail flooding a victim | Per-IP limit plus a per-email limit (`MAIL_RATE_LIMIT_EMAIL_MAX`, default 3 per window) on forgot-password and resend-verification, applied to every email whether or not it exists | `account.routes.ts` |
| Token guessing on verify/reset | The token must be exactly 43 base64url chars before any DB lookup; per-IP limits; one generic 400 for unknown, used, expired, voided and wrong-purpose tokens. An invalid reset token never costs an argon2 hash | `account.schemas.ts`, `account.service.ts` |
| Sessions surviving a password reset | Reset sets the new argon2id hash and `passwordChangedAt`, revokes **every** refresh family, clears lockout and clears the cookie. Access tokens issued before the change are refused | `account.service.ts` (`resetPassword`) |
| Sessions surviving a password change | Requires the current password. Revokes every refresh family except the current one (found only from a live, unrotated refresh cookie of the same user; otherwise all are revoked). Returns a fresh access token. Origin-checked, plus a per-user limit against current-password guessing with a stolen access token | `account.service.ts` (`changePassword`) |
| Old access tokens after a password change | Access tokens carry a signed `iat_ms` (millisecond issue time, which must fall inside the `iat` second). `authenticate` refuses any token issued before `passwordChangedAt`, with ms precision | `src/lib/jwt.ts`, `authenticate.ts` |
| Seed misuse | The seed refuses to run when `NODE_ENV=production`, before reading credentials or connecting. It never overwrites an existing password and never prints credentials. Every ADMIN grant it makes writes a `ROLE_CHANGED` audit row | `prisma/seed-lib.ts`, `prisma/seed.ts` |

## Audit coverage

Audit rows hold the event, user id (if known), IP, user agent (capped at 256 chars, control characters stripped) and small metadata. They never hold passwords, tokens, hashes or emails; `audit.service.ts` enforces this for every caller.

| Event | Written when |
|---|---|
| `REGISTER` | Every registration (`result: created` or `duplicate`) |
| `LOGIN_SUCCESS` / `LOGIN_FAILURE` | Every login (`reason: unknown_user`, `bad_password`, `locked`, `unverified`) |
| `ACCOUNT_LOCKED` | A lock is actually set |
| `TOKEN_REFRESH` / `REFRESH_TOKEN_REUSE` | Every rotation, and every replay or lost race (with the revoked count) |
| `LOGOUT` | A real session family is revoked |
| `EMAIL_VERIFICATION_SENT` / `EMAIL_VERIFIED` | Verification mail sent or resent; email verified |
| `PASSWORD_RESET_REQUESTED` / `PASSWORD_RESET_COMPLETED` | Every reset request (known or unknown email); every completed reset |
| `PASSWORD_CHANGED` | A completed change (with revoked count and whether this session was kept) |
| `ACCESS_DENIED` | Wrong current password on change-password |
| `ROLE_DENIED` | An authenticated user without the required role hits a role-protected route (`requiredRole`, `area`, `method`) |
| `ROLE_CHANGED` | The seed creates an admin or promotes an existing account |

**Deliberately not in the audit table:** requests with no authenticated user (401s, Origin 403s, 429s, invalid verify/reset tokens). They appear in the pino request log with their status code. Writing a database row for each would let an anonymous attacker flood the audit table.

## OWASP Top 10 (2021) review — step 6

The review covered `src/`, `prisma/`, the CI workflow and the dependency tree. No **high** severity findings were found. The two **medium** findings that could be fixed in code were fixed. The other mediums are design limits, listed as accepted with the reason.

| # | Category | Finding | Severity | Status |
|---|---|---|---|---|
| 1 | A01 Broken access control | No role gate existed yet, and the `AuditEvent` enum had no value for a role denial | Medium | **Fixed**: `requireRole` (role from DB), `ROLE_DENIED` enum value + migration |
| 2 | A01 Broken access control | Admins can read every user's email through `/admin/users`, and these reads are not audited | Low | Accepted limit (by design for an admin; an `ADMIN_READ` audit event is a future improvement) |
| 3 | A02 Cryptographic failures | One HS256 signing key with no `kid` or rotation: rotating `JWT_SECRET` logs every user out | Low | Accepted limit |
| 4 | A02 Cryptographic failures | The app speaks plain HTTP; TLS and HSTS enforcement depend on the hosting platform's proxy | Low | Accepted (deployment requirement, see README) |
| 5 | A03 Injection | None found: Prisma only (no raw SQL anywhere in `src/`), `.strict()` Zod on every input, email header injection rejected | — | No action |
| 6 | A04 Insecure design | An attacker who knows an email can keep that account locked (lockout DoS) | Medium | Accepted limit (bounded by fixed lock length and per-email limit) |
| 7 | A04 Insecure design | No absolute maximum session age: a client that keeps refreshing keeps its session | Medium | Accepted limit |
| 8 | A04 Insecure design | An access token stays valid for up to 10 minutes after logout | Low | Accepted limit (short TTL; role and password changes still apply at once) |
| 9 | A05 Security misconfiguration | helmet defaults sent an HTML-oriented CSP and `X-Frame-Options: SAMEORIGIN` | Low | **Fixed**: API-only CSP (`default-src 'none'`, `frame-ancestors 'none'`), `DENY` |
| 10 | A05 Security misconfiguration | `Cache-Control: no-store` was set per route, so 401/403/404/429 and health responses were cacheable | Low | **Fixed**: global `no-store` |
| 11 | A05 Security misconfiguration | `TRUST_PROXY` defaults to 0: behind a proxy, every client shares the proxy's IP for rate limiting unless it is set | Low | Accepted (documented deployment step) |
| 12 | A06 Vulnerable components | `npm audit`: 0 vulnerabilities (all dependencies, and with `--omit=dev`) on 2026-12-18 | — | No action; CI runs `npm audit --audit-level=high`, Dependabot weekly |
| 13 | A06 Vulnerable components | Several dependencies use `^` ranges in `package.json` | Low | Accepted (the lockfile and `npm ci` pin exact versions) |
| 14 | A07 Identification and authentication failures | No multi-factor authentication | Medium | Accepted limit (out of scope for this project) |
| 15 | A07 Identification and authentication failures | Rate-limit counters are in memory, per process | Medium | Accepted limit (needs a shared store such as Redis before running more than one instance) |
| 16 | A07 Identification and authentication failures | The common-password list is small and hand-built (804 entries) | Low | Accepted limit |
| 17 | A08 Software and data integrity failures | GitHub Actions are pinned by tag, not by commit SHA | Low | Accepted limit |
| 18 | A09 Logging and monitoring failures | The 500 handler logged the whole error object. Prisma error messages (and stacks) can repeat query arguments such as an email | Medium | **Fixed**: `loggableError` keeps only class name and code for Prisma errors (tested) |
| 19 | A09 Logging and monitoring failures | The seed granted ADMIN without an audit row | Medium | **Fixed**: `ROLE_CHANGED` on create or promotion (tested) |
| 20 | A09 Logging and monitoring failures | Anonymous denials (401, 403 Origin, 429) are only in request logs, and there is no alerting | Low | Accepted (design choice, see Audit coverage) |
| 21 | A10 SSRF | None found: the server makes no outbound requests built from input; email link origins come from config | — | No action |

## Testing

- `npm test` runs 413 tests with no database: unit tests, Supertest route tests over in-memory fakes, and malicious-input tests.
- **16 tests are skipped unless `TEST_DATABASE_URL` points at a Neon test branch:** `tests/auth.int.test.ts` (4), `tests/sessions.int.test.ts` (4), `tests/account.int.test.ts` (5) and `tests/admin.int.test.ts` (3). They exercise the real Postgres behaviour that fakes can only imitate: real race conditions, real hashed rows, and real audit rows. They have not been run in CI.
- Step 6 security tests: `tests/rbac.routes.test.ts`, `tests/admin.service.test.ts`, `tests/security.test.ts`.

## Configuration notes
- **COOKIE_SECURE** defaults to `true`. Config validation refuses `false` when `NODE_ENV=production`. Set it to `false` only in development or test over plain `http://localhost`, where browsers would otherwise drop the cookie.
- **APP_BASE_URL** is the front-end origin used in email links. It must be an origin only (no path), and https in production. It is config, never taken from a request `Host` header, so a forged Host cannot redirect reset links (host-header poisoning).
- **MAIL_RATE_LIMIT_EMAIL_MAX** (default 3, max 20) caps mail-sending requests per email per `AUTH_RATE_LIMIT_WINDOW_MS`.
- **JWT_SECRET** must be at least 32 characters with no whitespace. Generate it with `node -e "console.log(require('node:crypto').randomBytes(32).toString('base64url'))"`.
- **TRUST_PROXY** must equal the number of reverse proxies in front of the app (often 1 on a PaaS). Too low and all clients share one rate-limit bucket; too high and clients can spoof their IP.
- **Roles** are changed only in the database (the seed, or a manual update). There is no API to change a role.

## Known limits
- **Common-password list is small and hand-built.** It has **804 entries**, written by hand for this project from well-known weak base words combined with typical suffixes (e.g. `password1234`, `iloveyou2026`), keyboard walks and digit runs, keeping only entries of 12+ chars. It is **not** a breach corpus and not a "top 10k" list. A stronger option is a k-anonymity check against Have I Been Pwned or a vetted large list such as SecLists. That is not done yet.
- **Email sending is a mock.** `createMockMailer` prints emails to the console in development, does nothing in test, and **refuses to start in production**. A real provider (SES, Postmark, SendGrid…) behind the `Mailer` interface is required before production. It must use TLS and SPF/DKIM/DMARC, and its errors must not be logged with the recipient or the link. Until then the server cannot run with `NODE_ENV=production`.
- **The dev console shows live tokens.** In development the mock mailer prints working verification and reset links (the recipient is masked). Treat a development console or log file as sensitive, and never point a development server at real user data.
- **Background mail work is in-process.** It is not a durable queue: a crash or restart loses pending emails (the user can ask again). It is bounded only by the rate limiters. Production should use a queue with retries.
- **No "your password was changed" email** is sent yet, and there is no notice when someone requests a reset for your account.
- **Concurrent token requests.** Two forgot-password (or resend) requests for the same account at the same instant can each void older tokens and then each create one, leaving two valid links until either is used (a successful reset voids the other). The per-email limit keeps this small.
- **Old verification, reset and refresh token rows are not cleaned up yet.** Refresh rows still serve reuse detection. A scheduled job should delete rows long past `expiresAt`.
- **Timing equality is about argon2 work, not the whole request.** Every login path runs exactly one argon2 verify, and every register runs one hash (tests check this with spies). Small differences such as DB writes on failure remain. The rate limiters are the main defense against statistical timing attacks.
- **Lockout can be abused for denial of service:** an attacker who knows an email can keep the account locked. This is bounded by the fixed lock length and by the per-email rate limit.
- **Rate limit counters are in memory and per process.** Multiple instances need a shared store such as Redis.
- **The passwordChangedAt check depends on clocks.** It compares the token's `iat_ms` with `passwordChangedAt` in milliseconds. With several app instances, their clocks must be in sync (NTP). A login that races a reset with the old password, in the few milliseconds before the reset commits, can survive it. An access token otherwise stays valid until it expires (10 min max); logout does not revoke it.
- **No absolute maximum session age.** Each rotation gives the new refresh token a fresh `REFRESH_TOKEN_TTL_DAYS` expiry, so a client that keeps refreshing can extend one session indefinitely. A fix would store the family's start time and refuse rotation past a hard cap.
- **A lost refresh race counts as reuse.** Two parallel refreshes with the same cookie (e.g. two browser tabs) revoke the whole family and log the user out. This is deliberate (strict mode). Clients must serialize refresh calls.
- **Cookie routes reject requests without an Origin header.** `/auth/refresh`, `/auth/logout` and `/auth/change-password` are meant for browsers. Non-browser clients would need a different flow.
- **change-password needs the refresh cookie to keep the current session.** A client that cannot send it is logged out everywhere, this session included, apart from the returned access token.
- **Admin reads are not audited**, and there is no API to change roles (by design: roles change only in the database, where the seed audits its own grants; a manual SQL update is not audited).
- **No MFA, and no alerting** on audit events. The audit table is the data source a future alerting job would read.
