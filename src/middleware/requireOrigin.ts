import type { RequestHandler } from "express";

export const FORBIDDEN_RESPONSE = { error: "Forbidden" } as const;

/**
 * CSRF defence in depth for cookie-authenticated routes (on top of SameSite=Strict).
 * Browsers always send Origin on a cross-site or same-site POST. A missing Origin,
 * a "null" Origin (sandboxed iframes, file://) or any origin outside the exact
 * allowlist is refused before the cookie is read.
 */
export function requireAllowedOrigin(origins: readonly string[]): RequestHandler {
  const allowed = new Set(origins);
  return (req, res, next) => {
    const origin = req.get("origin");
    if (origin !== undefined && allowed.has(origin)) return next();
    res.set("Cache-Control", "no-store");
    res.status(403).json(FORBIDDEN_RESPONSE);
  };
}
