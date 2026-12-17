import { Router, type Request, type Response } from "express";
import type { Env } from "../../config/env.js";
import { emailRateLimit, routeIpRateLimit } from "../../middleware/rateLimit.js";
import { requireAllowedOrigin } from "../../middleware/requireOrigin.js";
import { clearRefreshCookie, readRefreshCookie, setRefreshCookie } from "../../lib/tokens.js";
import { emptyBodySchema, loginSchema, publicIssues, registerSchema } from "./auth.schemas.js";
import type { AuthService, RequestContext } from "./auth.service.js";

export const REGISTER_RESPONSE = { message: "Registration received" } as const;
export const LOGIN_FAILED_RESPONSE = { error: "Invalid email or password" } as const;
export const REFRESH_FAILED_RESPONSE = { error: "Invalid session" } as const;

function context(req: Request): RequestContext {
  return { ip: req.ip ?? null, userAgent: req.get("user-agent") ?? null };
}

function badRequest(res: Response, issues: ReturnType<typeof publicIssues>) {
  res.status(400).json({ error: "Invalid request", issues });
}

export function createAuthRouter(auth: AuthService, env: Env): Router {
  const router = Router();
  const w = env.AUTH_RATE_LIMIT_WINDOW_MS;

  // Body is parsed by the app-level express.json, so the email limiter can read it.
  router.post(
    "/register",
    routeIpRateLimit(w, env.AUTH_RATE_LIMIT_IP_MAX),
    emailRateLimit(w, env.AUTH_RATE_LIMIT_EMAIL_MAX),
    async (req, res) => {
      const parsed = registerSchema.safeParse(req.body);
      if (!parsed.success) return badRequest(res, publicIssues(parsed.error));
      await auth.register(parsed.data.email, parsed.data.password, context(req));
      // Identical for new and existing emails. No tokens here: the user logs in next.
      res.status(202).json(REGISTER_RESPONSE);
    },
  );

  router.post(
    "/login",
    routeIpRateLimit(w, env.AUTH_RATE_LIMIT_IP_MAX),
    emailRateLimit(w, env.AUTH_RATE_LIMIT_EMAIL_MAX),
    async (req, res) => {
      const parsed = loginSchema.safeParse(req.body);
      if (!parsed.success) return badRequest(res, publicIssues(parsed.error));
      const result = await auth.login(parsed.data.email, parsed.data.password, context(req));
      res.set("Cache-Control", "no-store");
      if (!result.ok) {
        // Unknown email, wrong password and locked account all end here, byte for byte the same.
        res.status(401).json(LOGIN_FAILED_RESPONSE);
        return;
      }
      setRefreshCookie(res, result.refreshToken, env.COOKIE_SECURE, env.REFRESH_TOKEN_TTL_DAYS);
      res.status(200).json({ accessToken: result.accessToken, tokenType: "Bearer", expiresIn: result.expiresIn });
    },
  );

  const originCheck = requireAllowedOrigin(env.CORS_ORIGINS);

  router.post("/refresh", routeIpRateLimit(w, env.AUTH_RATE_LIMIT_IP_MAX), originCheck, async (req, res) => {
    res.set("Cache-Control", "no-store");
    if (!emptyBodySchema.safeParse(req.body).success) return badRequest(res, []);
    const raw = readRefreshCookie(req.get("cookie"));
    const result = raw ? await auth.refresh(raw, context(req)) : { ok: false as const };
    if (!result.ok) {
      // Missing, malformed, unknown, expired, revoked and reused all look the same.
      clearRefreshCookie(res, env.COOKIE_SECURE);
      res.status(401).json(REFRESH_FAILED_RESPONSE);
      return;
    }
    setRefreshCookie(res, result.refreshToken, env.COOKIE_SECURE, env.REFRESH_TOKEN_TTL_DAYS);
    res.status(200).json({ accessToken: result.accessToken, tokenType: "Bearer", expiresIn: result.expiresIn });
  });

  router.post("/logout", routeIpRateLimit(w, env.AUTH_RATE_LIMIT_IP_MAX), originCheck, async (req, res) => {
    res.set("Cache-Control", "no-store");
    if (!emptyBodySchema.safeParse(req.body).success) return badRequest(res, []);
    await auth.logout(readRefreshCookie(req.get("cookie")), context(req));
    // Idempotent: the same 204 whether the session existed, was already gone, or never sent.
    clearRefreshCookie(res, env.COOKIE_SECURE);
    res.status(204).end();
  });

  return router;
}
