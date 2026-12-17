import { Router, type RequestHandler } from "express";
import type { Env } from "../../config/env.js";
import { requireRole } from "../../middleware/requireRole.js";
import { userRateLimit } from "../../middleware/rateLimit.js";
import type { AuditService } from "../audit/audit.service.js";
import { adminIssues, listUsersQuerySchema } from "./admin.schemas.js";
import type { AdminService } from "./admin.service.js";

/** Per-user budget on admin routes (per RATE_LIMIT_WINDOW_MS), on top of the global per-IP limit. */
export const ADMIN_USER_RATE_LIMIT = 100;

export function createAdminRouter(admin: AdminService, env: Env, authenticate: RequestHandler, audit: AuditService): Router {
  const router = Router();

  // Router-level, so EVERY /admin path (including unknown ones) is gated: 401, then the
  // per-user limit (it also caps how many ROLE_DENIED rows one account can write), then 403.
  router.use(
    (_req, res, next) => {
      res.set("Cache-Control", "no-store");
      next();
    },
    authenticate,
    userRateLimit(env.RATE_LIMIT_WINDOW_MS, ADMIN_USER_RATE_LIMIT),
    requireRole("ADMIN", audit),
  );

  router.get("/users", async (req, res) => {
    const parsed = listUsersQuerySchema.safeParse(req.query);
    if (!parsed.success) {
      res.status(400).json({ error: "Invalid request", issues: adminIssues(parsed.error) });
      return;
    }
    res.status(200).json(await admin.listUsers(parsed.data));
  });

  return router;
}
