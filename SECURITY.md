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
- **Access token revocation** (passwordChangedAt check) has a helper (`issuedBeforePasswordChange`), but it is enforced only once the auth middleware lands in step 4. It compares whole seconds, so a token issued in the same second as a password change is still accepted.
- The refresh token is issued at login, but the endpoints for rotation, reuse detection and logout arrive in step 4.
