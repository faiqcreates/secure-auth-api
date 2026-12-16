import { rateLimit } from "express-rate-limit";

/**
 * Global per-IP limiter. The key is req.ip, which is only derived from
 * X-Forwarded-For when "trust proxy" is set to the real number of proxy hops.
 */
export function globalRateLimit(windowMs: number, limit: number) {
  return rateLimit({
    windowMs,
    limit,
    standardHeaders: "draft-8",
    legacyHeaders: false,
    message: { error: "Too many requests" },
  });
}
