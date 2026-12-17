import { Router, type Request, type RequestHandler, type Response } from "express";
import type { Env } from "../../config/env.js";
import { emailRateLimit, routeIpRateLimit, userRateLimit } from "../../middleware/rateLimit.js";
import { requireAllowedOrigin } from "../../middleware/requireOrigin.js";
import { clearRefreshCookie, readRefreshCookie } from "../../lib/tokens.js";
import type { RequestContext } from "../auth/auth.service.js";
import { accountIssues, changePasswordSchema, emailOnlySchema, resetPasswordSchema, verifyEmailSchema } from "./account.schemas.js";
import type { AccountService } from "./account.service.js";

export const VERIFY_OK_RESPONSE = { message: "Email verified" } as const;
export const RESEND_RESPONSE = { message: "If the account needs verification, an email has been sent" } as const;
export const FORGOT_RESPONSE = { message: "If an account exists for this email, a reset link has been sent" } as const;
export const RESET_OK_RESPONSE = { message: "Password has been reset" } as const;
export const INVALID_TOKEN_RESPONSE = { error: "Invalid or expired token" } as const;
export const BAD_CURRENT_PASSWORD_RESPONSE = { error: "Current password is incorrect" } as const;

function context(req: Request): RequestContext {
  return { ip: req.ip ?? null, userAgent: req.get("user-agent") ?? null };
}

function badRequest(res: Response, issues: ReturnType<typeof accountIssues>) {
  res.status(400).json({ error: "Invalid request", issues });
}

const noStore: RequestHandler = (_req, res, next) => {
  res.set("Cache-Control", "no-store");
  next();
};

export function createAccountRouter(account: AccountService, env: Env, authenticate: RequestHandler): Router {
  const router = Router();
  const w = env.AUTH_RATE_LIMIT_WINDOW_MS;
  const ipMax = env.AUTH_RATE_LIMIT_IP_MAX;
  const mailMax = env.MAIL_RATE_LIMIT_EMAIL_MAX;

  // Every limiter call makes its own counter, so each route has its own budget.
  router.post("/verify-email", routeIpRateLimit(w, ipMax), noStore, async (req, res) => {
    const parsed = verifyEmailSchema.safeParse(req.body);
    if (!parsed.success) return badRequest(res, accountIssues(parsed.error));
    const ok = await account.verifyEmail(parsed.data.token, context(req));
    if (!ok) return void res.status(400).json(INVALID_TOKEN_RESPONSE);
    res.status(200).json(VERIFY_OK_RESPONSE);
  });

  // The per-email limiter runs for every email, existing or not, so a 429 reveals nothing.
  router.post("/resend-verification", routeIpRateLimit(w, ipMax), emailRateLimit(w, mailMax), noStore, (req, res) => {
    const parsed = emailOnlySchema.safeParse(req.body);
    if (!parsed.success) return badRequest(res, accountIssues(parsed.error));
    account.resendVerification(parsed.data.email, context(req)); // returns at once; work runs in the background
    res.status(202).json(RESEND_RESPONSE);
  });

  router.post("/forgot-password", routeIpRateLimit(w, ipMax), emailRateLimit(w, mailMax), noStore, (req, res) => {
    const parsed = emailOnlySchema.safeParse(req.body);
    if (!parsed.success) return badRequest(res, accountIssues(parsed.error));
    account.requestPasswordReset(parsed.data.email, context(req));
    res.status(202).json(FORGOT_RESPONSE);
  });

  router.post("/reset-password", routeIpRateLimit(w, ipMax), noStore, async (req, res) => {
    const parsed = resetPasswordSchema.safeParse(req.body);
    if (!parsed.success) return badRequest(res, accountIssues(parsed.error));
    const ok = await account.resetPassword(parsed.data.token, parsed.data.newPassword, context(req));
    if (!ok) return void res.status(400).json(INVALID_TOKEN_RESPONSE);
    // Every session was revoked: drop this browser's cookie too.
    clearRefreshCookie(res, env.COOKIE_SECURE);
    res.status(200).json(RESET_OK_RESPONSE);
  });

  router.post(
    "/change-password",
    routeIpRateLimit(w, ipMax),
    requireAllowedOrigin(env.CORS_ORIGINS), // it reads the refresh cookie, so it is a cookie route
    noStore,
    authenticate,
    userRateLimit(w, env.AUTH_RATE_LIMIT_EMAIL_MAX), // caps current-password guessing with a stolen access token
    async (req, res) => {
      const parsed = changePasswordSchema.safeParse(req.body);
      if (!parsed.success) return badRequest(res, accountIssues(parsed.error));
      const result = await account.changePassword(
        req.auth!.userId, // from the verified token only
        parsed.data.currentPassword,
        parsed.data.newPassword,
        readRefreshCookie(req.get("cookie")),
        context(req),
      );
      if (!result.ok) return void res.status(400).json(BAD_CURRENT_PASSWORD_RESPONSE);
      // No valid cookie means every session was revoked, so clear whatever the browser holds.
      if (!result.keptCurrentSession) clearRefreshCookie(res, env.COOKIE_SECURE);
      res.status(200).json({ accessToken: result.accessToken, tokenType: "Bearer", expiresIn: result.expiresIn });
    },
  );

  return router;
}
