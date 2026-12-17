import type { Request } from "express";
import { rateLimit } from "express-rate-limit";
import { sha256Hex } from "../lib/tokens.js";
import { normalizeEmail } from "../modules/auth/auth.schemas.js";

const COMMON = {
  standardHeaders: "draft-8",
  legacyHeaders: false,
  message: { error: "Too many requests" },
} as const;

/**
 * Global per-IP limiter. The key is req.ip, which is only derived from
 * X-Forwarded-For when "trust proxy" is set to the real number of proxy hops.
 */
export function globalRateLimit(windowMs: number, limit: number) {
  return rateLimit({ ...COMMON, windowMs, limit });
}

/** Stricter per-IP limiter for one auth route (same mechanics; each call makes its own counter). */
export const routeIpRateLimit = globalRateLimit;

/**
 * Key for the per-email limiter: the SAME normalization as the DB lookup, applied to
 * every email whether or not an account exists, so the limiter's behavior reveals nothing.
 * Hashed so raw emails never sit in the limiter store. Non-string emails share one bucket.
 */
export function emailRateLimitKey(req: Request): string {
  const raw: unknown = (req.body as { email?: unknown } | undefined)?.email;
  if (typeof raw !== "string" || raw.length > 320) return "email:invalid";
  return `email:${sha256Hex(normalizeEmail(raw))}`;
}

/** Per-email limiter: stops distributed guessing against one account from many IPs. */
export function emailRateLimit(windowMs: number, limit: number) {
  return rateLimit({ ...COMMON, windowMs, limit, keyGenerator: emailRateLimitKey });
}

/**
 * Per-user limiter for authenticated routes. Must run AFTER authenticate: the key is the
 * user id from the verified token, never from client input.
 */
export function userRateLimit(windowMs: number, limit: number) {
  return rateLimit({ ...COMMON, windowMs, limit, keyGenerator: (req) => `user:${req.auth?.userId ?? "none"}` });
}
