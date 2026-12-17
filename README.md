# secure-auth-api

A hand-built, security-focused authentication API (Node 22, TypeScript, Express, Prisma, PostgreSQL on Neon).

> Work in progress. See [PROGRESS.md](PROGRESS.md) for status.

## Run locally
```bash
npm install
cp .env.example .env   # then fill in values
npm run dev            # http://localhost:3000/api/v1/health
```

## Scripts
| Script | Purpose |
|---|---|
| `npm run dev` | Watch mode with tsx (loads `.env` via `--env-file`; `start` and `test` load it only if present) |
| `npm run typecheck` | `tsc --noEmit` |
| `npm test` | Vitest + Supertest |
| `npm run build` / `npm start` | Compile to `dist/` and run |

## Security baseline (so far)
- Config validated with Zod at boot; the app refuses to start with bad config.
- helmet headers, exact-match CORS allowlist, 10 kb JSON body limit.
- Per-IP rate limit keyed on `req.ip`; `TRUST_PROXY` sets the number of trusted proxy hops so `X-Forwarded-For` can't be spoofed.
- Generic error responses; details are logged server-side only, and logs redact credentials and emails.
- CI: typecheck, tests, `npm audit`; Dependabot for npm and Actions.
- `POST /api/v1/auth/register` and `/login`: argon2id, password policy, enumeration-safe responses, lockout, 10-min JWT, and a refresh token in an HttpOnly cookie (stored hashed). See [SECURITY.md](SECURITY.md).
- `POST /api/v1/auth/refresh`: rotates the refresh cookie in one DB transaction and returns a new access token. Replaying an old token revokes the whole session family. Origin-checked and rate-limited.
- `POST /api/v1/auth/logout`: revokes the session family and clears the cookie. Always 204.
- `GET /api/v1/users/me`: needs `Authorization: Bearer <accessToken>` and returns only safe profile fields.
- Account flows (all `Cache-Control: no-store`, all rate-limited):
  - `POST /api/v1/auth/verify-email` `{ token }`: 200, or a generic 400 for any bad token. Login is refused (generic 401) until the email is verified.
  - `POST /api/v1/auth/resend-verification` `{ email }`: always 202, same body.
  - `POST /api/v1/auth/forgot-password` `{ email }`: always 202, same body. The link is valid for 30 minutes; a new request voids the old link.
  - `POST /api/v1/auth/reset-password` `{ token, newPassword }`: 200; logs out every session and clears the cookie.
  - `POST /api/v1/auth/change-password` `{ currentPassword, newPassword }` (Bearer token + allowed Origin): 200 with a fresh access token. This session stays logged in; every other session ends.

## Verify an account in development
There is no real email provider yet. In development (`NODE_ENV=development`) the mock mailer prints each email to the **server console** instead of sending it:

```
[dev-mailer] to=a***@example.com subject="Verify your email"
Open this link to verify your email (valid for 24 hours):
http://localhost:5173/verify-email#token=Qm9x...43 chars...
```

1. Register: `POST /api/v1/auth/register`.
2. Copy the link from the server console. The token is the part after `#token=` (43 characters).
3. Without a front end, send it yourself:
   ```bash
   curl -X POST http://localhost:3000/api/v1/auth/verify-email \
     -H "Content-Type: application/json" -d '{"token":"<paste the 43 chars>"}'
   ```
4. Log in. A password reset link (`/reset-password#token=...`) works the same way, with `{"token":"...","newPassword":"..."}`.

The link's host comes from `APP_BASE_URL` (default `http://localhost:5173`). The token is in the `#fragment`, so a browser never sends it to a server or in a `Referer` header; the front end reads it and POSTs it. In `test` nothing is printed, and in `production` the server refuses to start with the mock mailer.

## Client notes
- Send refresh and logout from the browser with `credentials: "include"`, from an allowed origin. Requests without an `Origin` header are refused.
- Serialize refresh calls (one in flight at a time, across tabs). Two parallel refreshes with the same cookie are treated as token theft, and the user is logged out.
- Send change-password with `credentials: "include"` so the refresh cookie identifies the current session. Without it, every session (this one too) is logged out; use the returned access token and log in again when it expires.
- After a password change, replace the stored access token with the one in the response: the old one is refused.
