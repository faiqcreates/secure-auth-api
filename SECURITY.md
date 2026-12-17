# Security

Threats, mitigations and known limits. Updated each build step.

## Threats and mitigations

| Threat | Mitigation | Where |
|---|---|---|
| Password database leak | argon2id (19 MiB, t=2, p=1, OWASP baseline); no NUL-byte truncation | `src/lib/password.ts` |
| Weak or common passwords | 12–128 chars counted in code points after NFC; hand-built common-password list (see limits); a single repeated character is rejected | `src/lib/passwordPolicy.ts` |
| User enumeration (register) | Always 202 with the same body; a duplicate email still pays for one argon2 hash; no tokens on register | `auth.service.ts`, `auth.routes.ts` |
| User enumeration (login) | Unknown email, wrong password and locked account all return the same 401 body and headers. An unknown email is verified against a dummy hash made once at startup with the same argon2 parameters; a locked account still runs verify | `auth.service.ts` |
| Online brute force | Lockout after `LOCKOUT_THRESHOLD` failures for `LOCKOUT_MINUTES`. Attempts while locked never extend the lock, which bounds how long an attacker can keep a victim locked out. A success resets the counter. The lock is set with a conditional update, so concurrent failures cannot push the end time out | `auth.service.ts` |
| Distributed guessing / credential stuffing | Per-route per-IP limiter plus a per-email limiter keyed on SHA-256 of the normalized email, applied to every email whether or not the account exists | `src/middleware/rateLimit.ts` |
| JWT forgery or confusion | HS256 pinned (`none`, HS512 and RS256 are rejected); iss, aud, exp, sub (UUID) and jti required; 10-min TTL; claims are sub/iat/exp/jti only | `src/lib/jwt.ts` |
| Refresh token theft (XSS, DB leak) | 32 random bytes in an HttpOnly, SameSite=Strict cookie scoped to `Path=/api/v1/auth`; the DB stores only its SHA-256; `Cache-Control: no-store` on login | `src/lib/tokens.ts` |
| Mass assignment, injection, prototype pollution | Zod `.strict()` on every body; role and id are never read from input; Prisma only; errors never echo input or unknown key names | `auth.schemas.ts` |
| Stolen refresh token replayed | Rotated on every use. A used or revoked token presented again revokes the whole family and writes a `REFRESH_TOKEN_REUSE` audit event. Unknown, expired, revoked and reused tokens all get the same 401, and the cookie is cleared | `auth.service.ts` (`refresh`) |
| Refresh race (two requests, one token) | The rotation runs in one interactive transaction with a conditional claim (`UPDATE … WHERE revokedAt IS NULL AND replacedById IS NULL`). Postgres makes a concurrent claim wait, then match 0 rows, so only one can win, and the loser is treated as reuse | `auth.service.ts` (`rotate`) |
| CSRF on cookie routes | SameSite=Strict, plus an exact Origin allowlist check on `/auth/refresh` and `/auth/logout` (a missing or `null` Origin is refused) before the cookie is read | `src/middleware/requireOrigin.ts` |
| Cookie tossing / malformed cookie | The cookie is parsed by hand: exactly one `refresh_token`, exactly 43 base64url chars, or it is treated as missing (no DB lookup) | `src/lib/tokens.ts` (`readRefreshCookie`) |
| Session not ended on logout | Logout revokes the whole family and clears the cookie. It is idempotent: always 204 | `auth.service.ts` (`logout`) |
| Refresh/logout flooding | Per-route per-IP limiters, on top of the global limit | `auth.routes.ts` |
| Forged, expired or stale access token | `authenticate` requires `Bearer <jwt>` (max 2 KB), verifies it with the pinned algorithm, iss, aud and exp, then reloads the user. A token issued before `passwordChangedAt`, or for a deleted user, is refused. Every failure gives the same 401 + `WWW-Authenticate: Bearer`. The role comes from the DB, never from the token | `src/middleware/authenticate.ts` |
| Data leak from /me | Explicit Prisma `select` allowlist (id, email, role, emailVerifiedAt, createdAt), and the object is rebuilt before it is returned. The id comes only from the verified token | `src/modules/users/` |
| Secrets in logs or audit | pino redaction; audit metadata drops sensitive keys and secret-looking values; emails are never written to the audit log | `logger.ts`, `audit.service.ts` |

## Configuration notes
- **COOKIE_SECURE** defaults to `true`. Config validation refuses `false` when `NODE_ENV=production`. Set it to `false` only in development or test over plain `http://localhost`, where browsers would otherwise drop the cookie.
- **JWT_SECRET** must be at least 32 characters with no whitespace. Generate it with `node -e "console.log(require('node:crypto').randomBytes(32).toString('base64url'))"`.

## Known limits
- **Common-password list is small and hand-built.** It has **804 entries**, written by hand for this project from well-known weak base words combined with typical suffixes (e.g. `password1234`, `iloveyou2026`), keyboard walks and digit runs, keeping only entries of 12+ chars. It is **not** a breach corpus and not a "top 10k" list. A stronger option is a k-anonymity check against Have I Been Pwned or a vetted large list such as SecLists. That is not done yet.
- **Login works before email verification.** Until step 5 adds email verification, an account can log in as soon as it is registered, and the email is not proven to belong to the user.
- **Timing equality is about argon2 work, not the whole request.** Every login path runs exactly one argon2 verify, and every register runs one hash (tests check this with spies). Small differences such as DB writes on failure remain. The rate limiters are the main defense against statistical timing attacks.
- **Lockout can be abused for denial of service:** an attacker who knows an email can keep the account locked. This is bounded by the fixed lock length and by the per-email rate limit.
- **Rate limit counters are in memory and per process.** Multiple instances need a shared store such as Redis.
- **The passwordChangedAt check uses whole seconds** (JWT `iat` granularity), so a token issued in the same second as a password change is still accepted. An access token otherwise stays valid until it expires (10 min max); logout does not revoke it.
- **No absolute maximum session age.** Each rotation gives the new refresh token a fresh `REFRESH_TOKEN_TTL_DAYS` expiry, so a client that keeps refreshing can extend one session indefinitely. A fix would store the family's start time and refuse rotation past a hard cap.
- **Expired and revoked refresh token rows are not cleaned up yet.** They stay in the table (they still serve reuse detection). A scheduled job deleting rows long past `expiresAt` is needed.
- **A lost refresh race counts as reuse.** Two parallel refreshes with the same cookie (e.g. two browser tabs) revoke the whole family and log the user out. This is deliberate (strict mode). Clients must serialize refresh calls, for example with a single in-flight refresh promise or a cross-tab lock.
- **Cookie routes reject requests without an Origin header.** `/auth/refresh` and `/auth/logout` are meant for browsers. Non-browser clients (mobile, CLI, server-to-server) cannot use them as-is and would need a different flow (e.g. a separate token endpoint designed for that client type).
- **A refresh family is not revoked on password change yet.** That arrives with change and reset password in step 5.
