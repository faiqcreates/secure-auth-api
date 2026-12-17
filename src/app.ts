import express, { type Express, type RequestHandler } from "express";
import helmet from "helmet";
import cors from "cors";
import { pinoHttp } from "pino-http";
import type { Logger } from "pino";
import type { Env } from "./config/env.js";
import { globalRateLimit } from "./middleware/rateLimit.js";
import { errorHandler, notFound } from "./middleware/errorHandler.js";
import { createAccountRouter } from "./modules/account/account.routes.js";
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
}

export function createApp(env: Env, logger: Logger, deps: AppDeps = {}): Express {
  const app = express();

  // Only trust X-Forwarded-For from the configured number of proxy hops.
  app.set("trust proxy", env.TRUST_PROXY);
  app.disable("x-powered-by");

  app.use(pinoHttp({ logger }));
  app.use(helmet());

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

  app.use(globalRateLimit(env.RATE_LIMIT_WINDOW_MS, env.RATE_LIMIT_MAX));
  app.use(express.json({ limit: JSON_BODY_LIMIT, strict: true }));

  const api = express.Router();
  api.get("/health", (_req, res) => {
    res.json({ status: "ok" });
  });
  if (deps.authService) api.use("/auth", createAuthRouter(deps.authService, env));
  if (deps.accountService && deps.authenticate) api.use("/auth", createAccountRouter(deps.accountService, env, deps.authenticate));
  if (deps.authenticate && deps.usersService) api.use("/users", createUsersRouter(deps.usersService, deps.authenticate));
  app.use(API_PREFIX, api);

  app.use(notFound);
  app.use(errorHandler(logger));
  return app;
}
