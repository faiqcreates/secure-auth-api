import { createApp } from "./app.js";
import { EnvError, loadEnv } from "./config/env.js";
import { createAccessTokenService } from "./lib/jwt.js";
import { createLogger } from "./lib/logger.js";
import { createBackground, createMailer, MailerConfigError } from "./lib/mailer.js";
import { createAccountService } from "./modules/account/account.service.js";
import { createAdminService } from "./modules/admin/admin.service.js";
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

let mailer;
try {
  mailer = createMailer(env);
} catch (err) {
  // Refuse to start: a production server must never run on the mock mailer.
  console.error(err instanceof MailerConfigError ? err.message : "Failed to configure the mailer");
  process.exit(1);
}

const prisma = createPrismaClient(env.DATABASE_URL);
const audit = createAuditService(prisma, logger);

const tokens = createAccessTokenService({ secret: env.JWT_SECRET, issuer: env.JWT_ISSUER, audience: env.JWT_AUDIENCE });

const accountService = createAccountService({
  db: prisma,
  audit,
  tokens,
  mailer,
  background: createBackground(logger),
  appBaseUrl: env.APP_BASE_URL,
  mailDailyLimit: env.MAIL_DAILY_LIMIT,
  logger,
});

const authService = createAuthService({
  db: prisma,
  audit,
  tokens,
  onRegistered: (user, ctx) => accountService.sendVerification(user, ctx),
  // Once, at startup, with the same argon2id parameters as every real hash.
  dummyHash: await createDummyHash(),
  lockoutThreshold: env.LOCKOUT_THRESHOLD,
  lockoutMinutes: env.LOCKOUT_MINUTES,
  refreshTtlDays: env.REFRESH_TOKEN_TTL_DAYS,
  logger,
});

const app = createApp(env, logger, {
  authService,
  authenticate: createAuthenticate(tokens, prisma),
  usersService: createUsersService(prisma),
  accountService,
  adminService: createAdminService(prisma),
  audit,
});

// 0.0.0.0: hosts such as Render route traffic to the container's network interface, not to localhost.
const HOST = "0.0.0.0";
const server = app.listen(env.PORT, HOST, (err?: Error) => {
  if (err) {
    // For example EADDRINUSE. Express 5 passes listen errors here.
    logger.fatal({ code: (err as NodeJS.ErrnoException).code }, "could not start listening");
    process.exit(1);
  }
  logger.info({ host: HOST, port: env.PORT, env: env.NODE_ENV }, "server listening");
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
