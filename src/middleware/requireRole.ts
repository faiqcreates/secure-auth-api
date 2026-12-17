import type { RequestHandler } from "express";
import { AuditEvent, type AuditService } from "../modules/audit/audit.service.js";
import { UNAUTHORIZED_RESPONSE, type AuthContext } from "./authenticate.js";
import { FORBIDDEN_RESPONSE } from "./requireOrigin.js";

/**
 * Role gate. Must run AFTER authenticate: it reads only req.auth.role, which authenticate
 * loads from the database on every request. The role is never taken from the token, a
 * header, the query or the body, so a client cannot claim a role it does not have.
 *
 * - No req.auth (authenticate missing or skipped): 401, fail closed.
 * - Wrong role: 403 with a generic body, plus a ROLE_DENIED audit row (user, ip, user agent,
 *   required role and the mounted area; never tokens or request data).
 */
export function requireRole(required: AuthContext["role"], audit: AuditService): RequestHandler {
  return async (req, res, next) => {
    const auth = req.auth;
    if (!auth) {
      res.set("WWW-Authenticate", "Bearer");
      res.status(401).json(UNAUTHORIZED_RESPONSE);
      return;
    }
    if (auth.role === required) return next();

    await audit.record({
      event: AuditEvent.ROLE_DENIED,
      userId: auth.userId,
      ip: req.ip ?? null,
      userAgent: req.get("user-agent") ?? null,
      // req.baseUrl is the router's fixed mount path (e.g. /api/v1/admin), not the raw URL or query.
      metadata: { requiredRole: required, area: req.baseUrl, method: req.method },
    });
    res.set("Cache-Control", "no-store");
    res.status(403).json(FORBIDDEN_RESPONSE);
  };
}
