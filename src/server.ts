import { createApp } from "./app.js";
import { EnvError, loadEnv } from "./config/env.js";
import { createAccessTokenService } from "./lib/jwt.js";
import { createLogger } from "./lib/logger.js";
import { createDummyHash } from "./lib/password.js";
import { createPrismaClient } from "./lib/prisma.js";
import { createAuditService } from "./modules/audit/audit.service.js";
import { createAuthService } from "./modules/auth/auth.service.js";
import { createUsersService } from "./modules/users/users.service.js";
import { createAuthenticate } from "./middleware/authenticate.js";

let env;
try {
  env = loadEnv(process.env);
} catch (err) {
  // Message lists offending keys only, never their values.
  console.error(err instanceof EnvError ? err.message : "Failed to load configuration");
  process.exit(1);
}

const logger = createLogger(env.LOG_LEVEL);
const prisma = createPrismaClient(env.DATABASE_URL);

const tokens = createAccessTokenService({ secret: env.JWT_SECRET, issuer: env.JWT_ISSUER, audience: env.JWT_AUDIENCE });

const authService = createAuthService({
  db: prisma,
  audit: createAuditService(prisma, logger),
  tokens,
  // Once, at startup, with the same argon2id parameters as every real hash.
  dummyHash: await createDummyHash(),
  lockoutThreshold: env.LOCKOUT_THRESHOLD,
  lockoutMinutes: env.LOCKOUT_MINUTES,
  refreshTtlDays: env.REFRESH_TOKEN_TTL_DAYS,
});

const app = createApp(env, logger, {
  authService,
  authenticate: createAuthenticate(tokens, prisma),
  usersService: createUsersService(prisma),
});

const server = app.listen(env.PORT, () => {
  logger.info({ port: env.PORT, env: env.NODE_ENV }, "server listening");
});

function shutdown(signal: string) {
  logger.info({ signal }, "shutting down");
  server.close((err) => {
    void prisma.$disconnect().finally(() => {
      if (err) {
        logger.error({ err }, "error during shutdown");
        process.exit(1);
      }
      process.exit(0);
    });
  });
  // Force exit if connections do not drain in time.
  setTimeout(() => process.exit(1), 10_000).unref();
}

process.on("SIGTERM", () => shutdown("SIGTERM"));
process.on("SIGINT", () => shutdown("SIGINT"));
