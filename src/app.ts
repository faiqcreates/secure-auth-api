import express, { type Express, type RequestHandler } from "express";
import helmet from "helmet";
import cors from "cors";
import { pinoHttp } from "pino-http";
import type { Logger } from "pino";
import type { Env } from "./config/env.js";
import { globalRateLimit } from "./middleware/rateLimit.js";
import { errorHandler, notFound } from "./middleware/errorHandler.js";
import { createAccountRouter } from "./modules/account/account.routes.js";
import { createAdminRouter } from "./modules/admin/admin.routes.js";
import type { AdminService } from "./modules/admin/admin.service.js";
import type { AuditService } from "./modules/audit/audit.service.js";
import type { AccountService } from "./modules/account/account.service.js";
import { createAuthRouter } from "./modules/auth/auth.routes.js";
import type { AuthService } from "./modules/auth/auth.service.js";
import { createUsersRouter } from "./modules/users/users.routes.js";
import type { UsersService } from "./modules/users/users.service.js";

export const API_PREFIX = "/api/v1";
export const JSON_BODY_LIMIT = "10kb";

export interface AppDeps {
  /** When omitted (e.g. infrastructure-only tests) the /auth routes are not mounted. */
  authService?: AuthService;
  /** Both are needed to mount /users; built with createAuthenticate and createUsersService. */
  authenticate?: RequestHandler;
  usersService?: UsersService;
  /** Mounts the account flows under /auth; needs authenticate too (for change-password). */
  accountService?: AccountService;
  /** Mounts /admin (ADMIN only); needs authenticate and audit too. */
  adminService?: AdminService;
  audit?: AuditService;
}

/**
 * helmet tuned for a JSON-only API: the CSP allows nothing to load, run or frame,
 * so even a response a browser renders by mistake cannot execute script.
 */
export const HELMET_OPTIONS = {
  contentSecurityPolicy: {
    useDefaults: false,
    directives: {
      defaultSrc: ["'none'"],
      baseUri: ["'none'"],
      formAction: ["'none'"],
      frameAncestors: ["'none'"],
    },
  },
  frameguard: { action: "deny" },
  strictTransportSecurity: { maxAge: 31_536_000, includeSubDomains: true },
  referrerPolicy: { policy: "no-referrer" },
  crossOriginResourcePolicy: { policy: "same-origin" },
} as const;

export function createApp(env: Env, logger: Logger, deps: AppDeps = {}): Express {
  const app = express();

  // Only trust X-Forwarded-For from the configured number of proxy hops.
  app.set("trust proxy", env.TRUST_PROXY);
  app.disable("x-powered-by");

  app.use(pinoHttp({ logger }));
  app.use(helmet(HELMET_OPTIONS));
  // API responses carry tokens and personal data: no browser or proxy may cache any of them.
  app.use((_req, res, next) => {
    res.set("Cache-Control", "no-store");
    next();
  });

  const allowed = new Set(env.CORS_ORIGINS);
  app.use(
    cors({
      // Exact-match allowlist. Unknown origins get no CORS headers, so the browser blocks them.
      origin: (origin, cb) => cb(null, origin !== undefined && allowed.has(origin)),
      credentials: true,
      methods: ["GET", "POST"],
      allowedHeaders: ["Content-Type", "Authorization"],
      maxAge: 600,
    }),
  );

  // Before the rate limiter: the host polls this every few seconds, and a 429 would make it restart a
  // healthy server. It is a constant reply with no DB access.
  app.get(`${API_PREFIX}/health`, (_req, res) => {
    res.json({ status: "ok" });
  });

  app.use(globalRateLimit(env.RATE_LIMIT_WINDOW_MS, env.RATE_LIMIT_MAX));
  app.use(express.json({ limit: JSON_BODY_LIMIT, strict: true }));

  const api = express.Router();
  if (deps.authService) api.use("/auth", createAuthRouter(deps.authService, env));
  if (deps.accountService && deps.authenticate) api.use("/auth", createAccountRouter(deps.accountService, env, deps.authenticate));
  if (deps.authenticate && deps.usersService) api.use("/users", createUsersRouter(deps.usersService, deps.authenticate));
  if (deps.authenticate && deps.adminService && deps.audit) {
    api.use("/admin", createAdminRouter(deps.adminService, env, deps.authenticate, deps.audit));
  }
  app.use(API_PREFIX, api);

  app.use(notFound);
  app.use(errorHandler(logger));
  return app;
}
