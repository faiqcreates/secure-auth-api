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

## Client notes
- Send refresh and logout from the browser with `credentials: "include"`, from an allowed origin. Requests without an `Origin` header are refused.
- Serialize refresh calls (one in flight at a time, across tabs). Two parallel refreshes with the same cookie are treated as token theft, and the user is logged out.
